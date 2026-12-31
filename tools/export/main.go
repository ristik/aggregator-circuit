package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.mongodb.org/mongo-driver/mongo/readconcern"
)

type block struct {
	Index       primitive.Decimal128 `bson:"index"`
	Root        string               `bson:"rootHash"`
	Previous    string               `bson:"previousBlockHash"`
	Time        uint64               `bson:"referenceTime"`
	Certificate string               `bson:"unicityCertificate"`
	Proposal    string               `bson:"proposalId"`
}

type record struct {
	Index primitive.Decimal128 `bson:"leafIndex"`
	Key   string               `bson:"stateId"`
	Time  uint64               `bson:"referenceTime"`
	Data  struct {
		Transaction string `bson:"transactionHash"`
	} `bson:"certificationData"`
}

type round struct {
	Position    uint64      `json:"position"`
	Index       uint64      `json:"index"`
	Root        string      `json:"root"`
	Previous    string      `json:"previous"`
	Time        uint64      `json:"time"`
	Certificate string      `json:"certificate"`
	Leaves      [][2]string `json:"leaves"`
}

const header = "{\"format\":\"aggregator-history-v2\"}\n"

func (r round) validate() error {
	previous, root := r.Previous, r.Root
	if r.Position == 0 {
		if previous == "" {
			previous = strings.Repeat("0", 64)
		}
		if root == "" {
			root = strings.Repeat("0", 64)
		}
	}
	if len(r.Leaves) == 0 && !strings.EqualFold(previous, root) {
		return fmt.Errorf("block %d: changed root without leaves", r.Index)
	}
	return nil
}

func readRound(ctx context.Context, db *mongo.Database, b block, position uint64) (round, error) {
	index, err := strconv.ParseUint(b.Index.String(), 10, 64)
	if err != nil {
		return round{}, err
	}
	out := round{position, index, b.Root, b.Previous, b.Time, b.Certificate, make([][2]string, 0)}
	filter := bson.M{"blockNumber": b.Index, "proposalId": b.Proposal}
	if b.Proposal == "" {
		filter["proposalId"] = bson.M{"$in": bson.A{"", nil}}
	}
	opts := options.Find().SetSort(bson.D{{Key: "leafIndex", Value: 1}}).SetProjection(bson.M{"leafIndex": 1, "stateId": 1, "referenceTime": 1, "certificationData.transactionHash": 1})
	leaves, err := db.Collection("aggregator_records").Find(ctx, filter, opts)
	if err != nil {
		return round{}, err
	}
	defer leaves.Close(ctx)
	for leaves.Next(ctx) {
		var r record
		if err := leaves.Decode(&r); err != nil {
			return round{}, err
		}
		if r.Index.String() != strconv.Itoa(len(out.Leaves)) || r.Time != out.Time || r.Key == "" || r.Data.Transaction == "" {
			return round{}, fmt.Errorf("block %d: invalid record at leaf %d", index, len(out.Leaves))
		}
		out.Leaves = append(out.Leaves, [2]string{r.Key, r.Data.Transaction})
	}
	if err := leaves.Err(); err != nil {
		return round{}, err
	}
	return out, out.validate()
}

// Only a newline terminates a committed round. Check the last complete line
// against the source before appending, including its proposal's records.
func resume(f *os.File) (round, []byte, error) {
	reader := bufio.NewReader(f)
	first, err := reader.ReadString('\n')
	if errors.Is(err, io.EOF) && first == "" {
		_, err = f.WriteString(header)
		return round{}, nil, err
	}
	if err != nil || first != header {
		return round{}, nil, errors.New("invalid history export header")
	}
	var last []byte
	offset := int64(len(header))
	for {
		line, err := reader.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			if len(line) > 0 {
				if err := f.Truncate(offset); err != nil {
					return round{}, nil, err
				}
			}
			break
		}
		if err != nil {
			return round{}, nil, err
		}
		offset += int64(len(line))
		last = line
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return round{}, nil, err
	}
	var tip round
	if len(last) != 0 {
		if err := json.Unmarshal(last, &tip); err != nil {
			return round{}, nil, err
		}
	}
	return tip, last, nil
}

func export(ctx context.Context, db *mongo.Database, f *os.File) error {
	blocksCollection := db.Collection("blocks")
	var end block
	err := blocksCollection.FindOne(ctx, bson.M{"finalized": true}, options.FindOne().SetSort(bson.D{{Key: "index", Value: -1}}).SetProjection(bson.M{"index": 1})).Decode(&end)
	if err != nil {
		return err
	}
	tip, last, err := resume(f)
	if err != nil {
		return err
	}
	bounds := bson.M{"$lte": end.Index}
	filter := bson.M{"finalized": true, "index": bounds}
	position := uint64(0)
	if last != nil {
		index, err := primitive.ParseDecimal128(strconv.FormatUint(tip.Index, 10))
		if err != nil {
			return err
		}
		bounds["$gte"] = index
		position = tip.Position
	}
	opts := options.Find().SetSort(bson.D{{Key: "index", Value: 1}}).SetProjection(bson.M{"index": 1, "rootHash": 1, "previousBlockHash": 1, "referenceTime": 1, "unicityCertificate": 1, "proposalId": 1})
	blocks, err := blocksCollection.Find(ctx, filter, opts)
	if err != nil {
		return err
	}
	defer blocks.Close(ctx)
	for blocks.Next(ctx) {
		var b block
		if err := blocks.Decode(&b); err != nil {
			return err
		}
		row, err := readRound(ctx, db, b, position)
		if err != nil {
			return err
		}
		data, err := json.Marshal(row)
		if err != nil {
			return err
		}
		data = append(data, '\n')
		if last != nil {
			if !bytes.Equal(last, data) {
				return errors.New("last export record differs from database")
			}
			last = nil
		} else if _, err := f.Write(data); err != nil {
			return err
		}
		position++
		tip = row
	}
	if err := blocks.Err(); err != nil {
		return err
	}
	if last != nil {
		return errors.New("last export record missing from database")
	}
	if strconv.FormatUint(tip.Index, 10) != end.Index.String() {
		return errors.New("finalized end block missing from export")
	}
	return f.Sync()
}

func run() error {
	if len(os.Args) != 3 || os.Getenv("MONGODB_URI") == "" {
		return errors.New("set MONGODB_URI and pass DATABASE OUTPUT")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(os.Getenv("MONGODB_URI")).SetReadConcern(readconcern.Majority()))
	if err != nil {
		return err
	}
	defer client.Disconnect(context.Background())
	f, err := os.OpenFile(os.Args[2], os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	return export(ctx, client.Database(os.Args[1]), f)
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
