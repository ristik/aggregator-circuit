//! A release (the pinned circuits), the final objects and the final checks.
//!
//! The verifier holds: the profile compiled into this code, the SHA-256 of the release
//! manifest, and the genesis of the network. From these, from 96 bytes per shard and from the
//! weight in the object it builds every element of the statement itself.

use crate::circuit::{Outer, key_of, outer_config};
use crate::profile::{
    KIND_CHANGES, Key, Layout, MAX_PROOF_BYTES, MAX_SEGMENT, MAX_SHARDS, MAX_WEIGHT, Profile,
    Statement, check_specification, context, list_step,
};
use crate::prover::{Proof, Role};
use crate::{DIGEST, F};
use history::{Genesis, NETWORK_BYTES, Network, NetworkState, Shard, State};
use p3_circuit_prover::CircuitVerifier;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_recursion::artifact::{
    ArtifactLimits, CanonicalStatement, ExpectedVerifierArtifact, PortableArtifactExport,
    PortableArtifactImport, TypedArtifactVerifier, VerifiedArtifactProof,
};
use p3_recursion::prepared::TrustedPreparedInput;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

const FORMAT: &str = "unicity-join-release";
const VERSION: u32 = 2;
/// Bytes of a shard identifier at the start of an encoded state.
const SHARD_BYTES: usize = 33;
/// Bytes of a state without its shard: what a final object carries per shard.
pub(crate) const SUFFIX: usize = history::STATE_BYTES - SHARD_BYTES;

/// The manifest of `Profile::V2` and its SHA-256.
pub const V2_MANIFEST: &[u8] = include_bytes!("../release/unicity-join-v2.json");
pub const V2_PIN: [u8; 32] = [
    0xab, 0xc4, 0x97, 0x06, 0x15, 0x8e, 0x9d, 0xda, 0xcb, 0xc6, 0xb1, 0xd7, 0xf4, 0x61, 0xc4, 0x05,
    0x3d, 0x6a, 0x21, 0x16, 0x8f, 0x65, 0x3a, 0x85, 0x5f, 0xff, 0xf5, 0x7f, 0x7c, 0xb8, 0x98, 0x29,
];

/// The description of a circuit that a manifest holds.
pub(crate) fn describe(verifier: &CircuitVerifier<Outer>) -> Result<Vec<u8>, String> {
    verifier
        .encode_verifier_artifact(ArtifactLimits::default())
        .map_err(|e| format!("verifier description: {e:?}"))
}

/// The file that defines a release. Its bytes are `encode()` and nothing else; the verifier
/// pins their SHA-256.
#[derive(Serialize, Deserialize, PartialEq, Eq, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: String,
    pub version: u32,
    /// The specification ID of the profile the circuits were built with.
    pub specification: String,
    /// Verifier descriptions in hex: one wrap per layout of the span proof, in layout order.
    pub wraps: Vec<String>,
    pub merge_leaf: String,
    pub join: String,
}

impl Manifest {
    pub(crate) fn new(
        profile: &Profile,
        wraps: &[Vec<u8>],
        merge_leaf: &[u8],
        join: &[u8],
    ) -> Self {
        Self {
            format: FORMAT.into(),
            version: VERSION,
            // ASCII, as every profile is checked: one character per byte. JSON escapes it.
            specification: profile
                .specification
                .iter()
                .copied()
                .map(char::from)
                .collect(),
            wraps: wraps.iter().map(hex::encode).collect(),
            merge_leaf: hex::encode(merge_leaf),
            join: hex::encode(join),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut text = serde_json::to_string_pretty(self).expect("manifest text");
        text.push('\n');
        text.into_bytes()
    }

    /// The SHA-256 of the encoding: what a verifier pins.
    pub fn id(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }
}

/// A verifier rebuilt from pinned bytes only.
pub struct Pinned {
    verifier: TypedArtifactVerifier<Outer>,
}

impl Pinned {
    fn new(profile: &Profile, pinned: &[u8]) -> Result<Self, String> {
        let verifier = TypedArtifactVerifier::<Outer>::decode_with_config(
            outer_config(profile.outer)?,
            pinned,
            ExpectedVerifierArtifact::from_trusted_bytes(pinned),
            ArtifactLimits::default(),
        )
        .map_err(|e| format!("{e:?}"))?;
        if verifier.verifier().relation().trace_degree_bits() != profile.heights {
            return Err("a pinned circuit does not have the table heights of the profile".into());
        }
        Ok(Self { verifier })
    }

    pub fn key(&self) -> Key {
        key_of(self.verifier.verifier())
    }

    /// The proof is valid under the pinned circuit and states the digest `stated`.
    pub fn check(&self, proof: &[u8], stated: &Key) -> Result<(), String> {
        self.import(proof, stated).map(|_| ())
    }

    fn import(&self, proof: &[u8], stated: &Key) -> Result<VerifiedArtifactProof<Outer>, String> {
        let bytes = stated
            .iter()
            .flat_map(|v| v.as_canonical_u32().to_le_bytes())
            .collect::<Vec<_>>();
        self.verifier
            .import_proof(proof, CanonicalStatement::new(&bytes, stated.len()))
            .map_err(|e| format!("proof: {e:?}"))
    }
}

/// The pinned circuits of one release.
pub struct Release {
    profile: Profile,
    id: [u8; 32],
    wraps: Vec<Pinned>,
    merge_leaf: Pinned,
    join: Pinned,
}

impl Release {
    /// Read a manifest. `sha256` is the verifier's pin and is compared before the bytes are
    /// decoded; `profile` is the verifier's own.
    pub fn load(bytes: &[u8], sha256: &[u8; 32], profile: &Profile) -> Result<Self, String> {
        check_specification(profile.specification)?;
        let id: [u8; 32] = Sha256::digest(bytes).into();
        if id != *sha256 {
            return Err("the manifest is not the pinned one".into());
        }
        let manifest: Manifest =
            serde_json::from_slice(bytes).map_err(|e| format!("manifest: {e}"))?;
        if manifest.format != FORMAT || manifest.version != VERSION {
            return Err("manifest of another format or version".into());
        }
        if manifest.specification.as_bytes() != profile.specification {
            return Err("manifest of another specification".into());
        }
        if manifest.wraps.len() != Layout::ALL.len() {
            return Err("the manifest must have one wrap per layout of the span proof".into());
        }
        // One release has one manifest: the bytes must be what `Manifest::new` writes for
        // the decoded verifier descriptions (lower case hex, fixed layout, nothing else).
        let decode = |text: &String| hex::decode(text).map_err(|e| format!("manifest: {e}"));
        let wraps = manifest
            .wraps
            .iter()
            .map(decode)
            .collect::<Result<Vec<_>, _>>()?;
        let (merge_leaf, join) = (decode(&manifest.merge_leaf)?, decode(&manifest.join)?);
        if Manifest::new(profile, &wraps, &merge_leaf, &join).encode() != bytes {
            return Err("the manifest is not in its one encoding".into());
        }
        let release = Self {
            profile: *profile,
            id,
            wraps: wraps
                .iter()
                .map(|bytes| Pinned::new(profile, bytes))
                .collect::<Result<_, _>>()?,
            merge_leaf: Pinned::new(profile, &merge_leaf)?,
            join: Pinned::new(profile, &join)?,
        };
        let mut keys = release.wraps.iter().map(Pinned::key).collect::<Vec<_>>();
        keys.push(release.merge_leaf.key());
        keys.push(release.join.key());
        for (i, key) in keys.iter().enumerate() {
            if keys[..i].contains(key) {
                return Err("two pinned circuits have the same key".into());
            }
        }
        Ok(release)
    }

    /// The release of `docs/join.md`.
    pub fn v2() -> Result<Self, String> {
        Self::load(V2_MANIFEST, &V2_PIN, &Profile::V2)
    }

    /// The SHA-256 of the manifest.
    pub fn id(&self) -> [u8; 32] {
        self.id
    }

    /// The key every statement of this release carries: the key of the join.
    pub fn key(&self) -> Key {
        self.join.key()
    }

    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    pub fn wrap(&self, layout: Layout) -> &Pinned {
        // `load` requires exactly one wrap per layout.
        &self.wraps[layout.index()]
    }

    pub fn merge_leaf(&self) -> &Pinned {
        &self.merge_leaf
    }

    pub fn join(&self) -> &Pinned {
        &self.join
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.0.len() < n {
            return Err("object: truncated".into());
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u32(&mut self) -> Result<usize, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("four bytes")) as usize)
    }

    fn header(&mut self, magic: &[u8; 4]) -> Result<u8, String> {
        if self.take(4)? != magic {
            return Err("object: another kind or version".into());
        }
        Ok(self.take(1)?[0])
    }

    /// The weight of the proof, then the proof: the rest of the object, exactly.
    fn proof(mut self, present: bool) -> Result<(u32, Vec<u8>), String> {
        let weight = u32::from_le_bytes(self.take(4)?.try_into().expect("four bytes"));
        check_weight(present, weight)?;
        let length = self.u32()?;
        if length > MAX_PROOF_BYTES {
            return Err("object: proof too long".into());
        }
        if length != self.0.len() {
            return Err("object: proof length does not match the bytes that follow".into());
        }
        if present != (length != 0) {
            return Err("object: a proof is present exactly when something changed".into());
        }
        Ok((weight, self.0.to_vec()))
    }
}

/// An object without a proof has weight 0; with a proof the weight is from 1 to the maximum.
fn check_weight(proof: bool, weight: u32) -> Result<(), String> {
    match (proof, weight) {
        (false, 0) => Ok(()),
        (true, 1..=MAX_WEIGHT) => Ok(()),
        _ => Err("object: weight out of range".into()),
    }
}

/// What an object must satisfy when it is made and when it is read.
fn check_proof(present: bool, weight: u32, proof: &[u8]) -> Result<u32, String> {
    check_weight(present, weight)?;
    if proof.len() > MAX_PROOF_BYTES {
        return Err("object: proof too long".into());
    }
    if present == proof.is_empty() {
        return Err("object: a proof is present exactly when something changed".into());
    }
    u32::try_from(proof.len()).map_err(|_| "object: proof too long".to_string())
}

fn suffix(state: &State) -> [u8; SUFFIX] {
    state.encode()[SHARD_BYTES..]
        .try_into()
        .expect("state bytes")
}

fn with_suffix(shard: Shard, suffix: &[u8]) -> Result<State, String> {
    let mut bytes = zero_state(shard).encode()[..SHARD_BYTES].to_vec();
    bytes.extend(suffix);
    State::decode(&bytes).map_err(|e| format!("object: state: {e:?}"))
}

fn zero_state(shard: Shard) -> State {
    State {
        shard,
        count: 0,
        round: 0,
        time: 0,
        root: [0; 32],
        leaves: 0,
        digest: [0; 32],
    }
}

const HISTORY_MAGIC: &[u8; 4] = b"UJH\x02";
const NETWORK_MAGIC: &[u8; 4] = b"UJN\x02";

/// Which pinned circuit the proof of a history object was made under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryRole {
    /// No change since the anchor; no proof.
    Unchanged,
    /// One span proof of this layout, wrapped.
    Wrap(Layout),
    Join,
}

impl HistoryRole {
    fn byte(self) -> u8 {
        match self {
            Self::Unchanged => 0,
            Self::Wrap(Layout::Small) => 1,
            Self::Wrap(Layout::Medium) => 2,
            Self::Wrap(Layout::Large) => 3,
            Self::Join => 4,
        }
    }

    fn from_byte(byte: u8) -> Result<Self, String> {
        Ok(match byte {
            0 => Self::Unchanged,
            1 => Self::Wrap(Layout::Small),
            2 => Self::Wrap(Layout::Medium),
            3 => Self::Wrap(Layout::Large),
            4 => Self::Join,
            _ => return Err("object: no such role".into()),
        })
    }
}

/// The history of one shard since the anchor state of the segment.
/// Bytes: `"UJH" 2 | role | end state without shard (96) | weight (u32 LE) |
/// proof length (u32 LE) | proof`. Fields are private: an object exists only in a form the
/// decoder accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryObject {
    role: HistoryRole,
    end: [u8; SUFFIX],
    weight: u32,
    proof: Vec<u8>,
}

impl HistoryObject {
    /// `weight` is 0 without a proof, and the weight of the proof's statement otherwise.
    pub fn new(
        role: HistoryRole,
        end: &State,
        weight: u32,
        proof: Vec<u8>,
    ) -> Result<Self, String> {
        check_proof(role != HistoryRole::Unchanged, weight, &proof)?;
        Ok(Self {
            role,
            end: suffix(end),
            weight,
            proof,
        })
    }

    pub fn role(&self) -> HistoryRole {
        self.role
    }

    pub fn encode(&self) -> Vec<u8> {
        let length = u32::try_from(self.proof.len()).expect("checked when made");
        let mut bytes = HISTORY_MAGIC.to_vec();
        bytes.push(self.role.byte());
        bytes.extend(self.end);
        bytes.extend(self.weight.to_le_bytes());
        bytes.extend(length.to_le_bytes());
        bytes.extend(&self.proof);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let mut reader = Reader(bytes);
        let role = HistoryRole::from_byte(reader.header(HISTORY_MAGIC)?)?;
        let end = reader.take(SUFFIX)?.try_into().expect("suffix");
        let (weight, proof) = reader.proof(role != HistoryRole::Unchanged)?;
        Ok(Self {
            role,
            end,
            weight,
            proof,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkRole {
    /// No shard changed since the anchors; no proof.
    Unchanged,
    /// Exactly one shard changed.
    MergeLeaf,
    /// Two or more shards changed.
    Join,
}

/// A network checkpoint: the end state of every shard of the scheme, in scheme order.
/// Bytes: `"UJN" 2 | role | slots (u32 LE) | slots x 96 | weight (u32 LE) |
/// proof length (u32 LE) | proof`. Fields are private, as in `HistoryObject`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkObject {
    role: NetworkRole,
    ends: Vec<[u8; SUFFIX]>,
    weight: u32,
    proof: Vec<u8>,
}

impl NetworkObject {
    /// `ends` has one state per slot of the scheme, in scheme order.
    pub fn new(
        role: NetworkRole,
        ends: &[State],
        weight: u32,
        proof: Vec<u8>,
    ) -> Result<Self, String> {
        if ends.is_empty() || ends.len() > MAX_SHARDS {
            return Err("shard scheme out of range".into());
        }
        check_proof(role != NetworkRole::Unchanged, weight, &proof)?;
        Ok(Self {
            role,
            ends: ends.iter().map(suffix).collect(),
            weight,
            proof,
        })
    }

    pub fn role(&self) -> NetworkRole {
        self.role
    }

    pub fn encode(&self) -> Vec<u8> {
        let slots = u32::try_from(self.ends.len()).expect("checked when made");
        let length = u32::try_from(self.proof.len()).expect("checked when made");
        let mut bytes = NETWORK_MAGIC.to_vec();
        bytes.push(match self.role {
            NetworkRole::Unchanged => 0,
            NetworkRole::MergeLeaf => 1,
            NetworkRole::Join => 2,
        });
        bytes.extend(slots.to_le_bytes());
        for end in &self.ends {
            bytes.extend(end);
        }
        bytes.extend(self.weight.to_le_bytes());
        bytes.extend(length.to_le_bytes());
        bytes.extend(&self.proof);
        bytes
    }

    /// `slots` is the size of the verifier's shard scheme. The count in the object is
    /// compared with it before anything is allocated.
    pub fn decode(bytes: &[u8], slots: usize) -> Result<Self, String> {
        let mut reader = Reader(bytes);
        let role = match reader.header(NETWORK_MAGIC)? {
            0 => NetworkRole::Unchanged,
            1 => NetworkRole::MergeLeaf,
            2 => NetworkRole::Join,
            _ => return Err("object: no such role".into()),
        };
        if slots == 0 || slots > MAX_SHARDS {
            return Err("shard scheme out of range".into());
        }
        if reader.u32()? != slots {
            return Err("object: not one end state per shard of the scheme".into());
        }
        let ends = (0..slots)
            .map(|_| Ok(reader.take(SUFFIX)?.try_into().expect("suffix")))
            .collect::<Result<Vec<_>, String>>()?;
        let (weight, proof) = reader.proof(role != NetworkRole::Unchanged)?;
        Ok(Self {
            role,
            ends,
            weight,
            proof,
        })
    }
}

/// One authenticated state per shard of the scheme, in scheme order, from which a segment
/// starts: the genesis states (segment 0) or the end states of the verified checkpoint that
/// closed the segment before.
#[derive(Clone)]
pub struct Anchors {
    genesis: [u8; 32],
    segment: u32,
    states: Vec<State>,
}

impl Anchors {
    pub fn genesis(genesis: &Genesis) -> Result<Self, String> {
        let shards = genesis.shards();
        if shards.is_empty() || shards.len() > MAX_SHARDS {
            return Err("shard scheme out of range".into());
        }
        let states = shards
            .iter()
            .map(|shard| genesis.start(*shard).map_err(|e| format!("genesis: {e:?}")))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            genesis: genesis.digest(),
            segment: 0,
            states,
        })
    }

    pub fn segment(&self) -> u32 {
        self.segment
    }

    pub fn states(&self) -> &[State] {
        &self.states
    }

    fn start(&self, shard: Shard) -> Result<&State, String> {
        // In scheme order, which is ascending.
        let slot = self.states.binary_search_by_key(&shard, |s| s.shard);
        Ok(&self.states[slot.map_err(|_| "no such shard in the scheme")?])
    }

    fn context(&self, release: &Release, genesis: &Genesis) -> Result<Key, String> {
        if genesis.digest() != self.genesis {
            return Err("anchors of another genesis".into());
        }
        context(release.profile.specification, &self.genesis, self.segment)
    }
}

/// A verified network checkpoint. Only `check_network` makes one, and nothing can change it:
/// the anchors that `close` returns are exactly the end states that were verified.
pub struct Checkpoint {
    genesis: [u8; 32],
    segment: u32,
    ends: Vec<State>,
    network: NetworkState,
}

impl Checkpoint {
    pub fn segment(&self) -> u32 {
        self.segment
    }

    /// The verified end state of every slot, in scheme order.
    pub fn ends(&self) -> &[State] {
        &self.ends
    }

    /// The network state of these end states, as the `history` crate computes it.
    pub fn network(&self) -> NetworkState {
        self.network
    }

    /// Close the segment with this checkpoint: the next segment starts from its end states.
    /// The last possible segment cannot be closed.
    pub fn close(self) -> Result<Anchors, String> {
        if self.segment >= MAX_SEGMENT {
            return Err("segment number out of range".into());
        }
        Ok(Anchors {
            genesis: self.genesis,
            segment: self.segment + 1,
            states: self.ends,
        })
    }
}

/// The 76 elements of one changed shard: shard, start, end, kind.
fn listed(start: &State, end: &State) -> Result<Vec<F>, String> {
    let mut elements = span::public_values(*start, *end)
        .map_err(|e| format!("states: {e:?}"))?
        .to_vec();
    elements.push(F::from_u32(KIND_CHANGES));
    Ok(elements)
}

/// The proof of an object that passed its final check.
struct Checked {
    role: Role,
    proof: VerifiedArtifactProof<Outer>,
    statement: Statement,
}

impl Checked {
    /// The proof in the form in which the prover takes it as a child.
    fn into_proof(self) -> Result<Proof, String> {
        let TrustedPreparedInput::BatchStark { proof, .. } = self.proof.as_input() else {
            return Err("a proof of the release is a batch proof".into());
        };
        // The library lends the proof and has no copy of it but through its serialization.
        let bytes = postcard::to_allocvec(proof).map_err(|e| format!("proof copy: {e}"))?;
        Ok(Proof {
            role: self.role,
            proof: postcard::from_bytes(&bytes).map_err(|e| format!("proof copy: {e}"))?,
            statement: self.statement,
        })
    }
}

/// A span of changes of one shard from `start`, in the segment of `anchors`. Not a final
/// check by itself: the caller must have authenticated `start` and that its shard belongs to
/// the scheme. `check_history` takes the start from the anchors.
pub fn check_span(
    release: &Release,
    genesis: &Genesis,
    anchors: &Anchors,
    start: &State,
    object: &[u8],
) -> Result<State, String> {
    read_span(release, genesis, anchors, start, object).map(|(end, _)| end)
}

fn read_span(
    release: &Release,
    genesis: &Genesis,
    anchors: &Anchors,
    start: &State,
    object: &[u8],
) -> Result<(State, Option<Checked>), String> {
    let context = anchors.context(release, genesis)?;
    let object = HistoryObject::decode(object)?;
    let end = with_suffix(start.shard, &object.end)?;
    let (role, pinned) = match object.role {
        HistoryRole::Unchanged => {
            return if end == *start {
                Ok((end, None))
            } else {
                Err("no proof, but the end state is not the start state".into())
            };
        }
        HistoryRole::Wrap(layout) => (Role::Wrap(layout), release.wrap(layout)),
        HistoryRole::Join => (Role::Join, &release.join),
    };
    // What the circuits enforce, refused here before the proof is read: a wrap weighs 1 and
    // a join at least 2.
    if (object.weight == 1) != matches!(object.role, HistoryRole::Wrap(_)) {
        return Err("the weight does not fit the role".into());
    }
    if end.count <= start.count {
        return Err("the end state is not after the start state".into());
    }
    let vector = span::public_values(*start, end).map_err(|e| format!("states: {e:?}"))?;
    let statement = Statement::changes(&vector, context, release.key(), object.weight)?;
    let proof = pinned.import(&object.proof, &statement.digest())?;
    let checked = Checked {
        role,
        proof,
        statement,
    };
    Ok((end, Some(checked)))
}

/// Final check of one shard's history since the anchor state of the segment.
pub fn check_history(
    release: &Release,
    genesis: &Genesis,
    anchors: &Anchors,
    shard: Shard,
    object: &[u8],
) -> Result<State, String> {
    check_span(release, genesis, anchors, anchors.start(shard)?, object)
}

/// `check_history` for a prover that goes on from the object: also returns its proof, which
/// the join takes as its left part. There is none if nothing changed.
pub fn resume_history(
    release: &Release,
    genesis: &Genesis,
    anchors: &Anchors,
    shard: Shard,
    object: &[u8],
) -> Result<(State, Option<Proof>), String> {
    let (end, checked) = read_span(release, genesis, anchors, anchors.start(shard)?, object)?;
    Ok((end, checked.map(Checked::into_proof).transpose()?))
}

/// Final check of a network checkpoint: one end state per shard of the scheme. A shard whose
/// end state equals its anchor did not change and is not in the proof. The changed shards, in
/// scheme order, are folded into the list digest the proof must end with.
pub fn check_network(
    release: &Release,
    genesis: &Genesis,
    anchors: &Anchors,
    object: &[u8],
) -> Result<Checkpoint, String> {
    read_network(release, genesis, anchors, object).map(|(checkpoint, _)| checkpoint)
}

/// `check_network` for a prover that goes on from the object: also returns its proof, the
/// list of the shards that changed, for `Prover::append`. There is none if nothing changed.
pub fn resume_network(
    release: &Release,
    genesis: &Genesis,
    anchors: &Anchors,
    object: &[u8],
) -> Result<(Checkpoint, Option<Proof>), String> {
    let (checkpoint, checked) = read_network(release, genesis, anchors, object)?;
    Ok((checkpoint, checked.map(Checked::into_proof).transpose()?))
}

fn read_network(
    release: &Release,
    genesis: &Genesis,
    anchors: &Anchors,
    object: &[u8],
) -> Result<(Checkpoint, Option<Checked>), String> {
    let context = anchors.context(release, genesis)?;
    let object = NetworkObject::decode(object, anchors.states.len())?;
    let mut ends = Vec::with_capacity(anchors.states.len());
    let mut digest = [F::ZERO; DIGEST];
    let mut changed: u32 = 0;
    for (anchor, end) in anchors.states.iter().zip(&object.ends) {
        let end = with_suffix(anchor.shard, end)?;
        if end != *anchor {
            if end.count <= anchor.count {
                return Err("an end state differs from its anchor without being after it".into());
            }
            digest = list_step(digest, &listed(anchor, &end)?);
            changed = changed.checked_add(1).ok_or("position out of range")?;
        }
        ends.push(end);
    }
    let pinned = match (changed, object.role) {
        (0, NetworkRole::Unchanged) => None,
        (1, NetworkRole::MergeLeaf) => Some((Role::MergeLeaf, &release.merge_leaf)),
        (2.., NetworkRole::Join) => Some((Role::Join, &release.join)),
        _ => return Err("the role does not fit the number of changed shards".into()),
    };
    let mut checked = None;
    if let Some((role, pinned)) = pinned {
        // Each changed shard weighs at least 2: one wrap and its merge leaf.
        if object.weight < 2 * changed {
            return Err("the weight is below two per changed shard".into());
        }
        let statement = Statement::shards(
            (0, [F::ZERO; DIGEST]),
            (changed, digest),
            context,
            release.key(),
            object.weight,
        )?;
        let proof = pinned.import(&object.proof, &statement.digest())?;
        checked = Some(Checked {
            role,
            proof,
            statement,
        });
    }
    let network = Network::new(genesis, &ends).map_err(|e| format!("network: {e:?}"))?;
    let checkpoint = Checkpoint {
        genesis: anchors.genesis,
        segment: anchors.segment,
        ends,
        network: network.state(),
    };
    Ok((checkpoint, checked))
}

/// One segment of the trusted schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub segment: u32,
    /// Specification ID of the release this segment is proven under.
    pub specification: [u8; 15],
    /// SHA-256 of that release's manifest.
    pub pin: [u8; 32],
    /// If given: the network state (40 bytes) the segment must be closed with.
    pub closing: Option<[u8; NETWORK_BYTES]>,
}

/// The trusted sequence of releases: which release proves which segment. It comes from the
/// verifier's distribution, like the pins it contains. One release may serve several
/// consecutive segments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schedule(Vec<Step>);

impl Schedule {
    /// Segments 0, 1, 2, ... without a gap; at least one, at most `MAX_SEGMENT + 1`.
    pub fn new(steps: Vec<Step>) -> Result<Self, String> {
        if steps.is_empty() {
            return Err("schedule: no segment".into());
        }
        if steps.len() > MAX_SEGMENT as usize + 1 {
            return Err("schedule: segment number out of range".into());
        }
        for (i, step) in steps.iter().enumerate() {
            if u32::try_from(i) != Ok(step.segment) {
                return Err("schedule: segments must be numbered 0, 1, 2, ... in order".into());
            }
            check_specification(&step.specification).map_err(|e| format!("schedule: {e}"))?;
        }
        Ok(Self(steps))
    }

    pub fn steps(&self) -> &[Step] {
        &self.0
    }

    /// The loaded release of a step: found by its pin, with the specification the step names.
    fn release<'a>(step: &Step, releases: &[&'a Release]) -> Result<&'a Release, String> {
        let release = releases
            .iter()
            .find(|release| release.id == step.pin)
            .ok_or("schedule: no loaded release has the pin of a segment")?;
        if *release.profile.specification != step.specification {
            return Err("schedule: the pinned release has another specification".into());
        }
        Ok(release)
    }

    /// Check the closing network checkpoint of every segment but the last, each under the
    /// release of its step and from the anchors reached so far. Returns the anchors of the
    /// last segment and its release. `closings` has one object per closed segment.
    pub fn anchors<'a>(
        &self,
        genesis: &Genesis,
        releases: &[&'a Release],
        closings: &[&[u8]],
    ) -> Result<(Anchors, &'a Release), String> {
        let (last, closed) = self.0.split_last().expect("not empty");
        if closings.len() != closed.len() {
            return Err("schedule: one closing checkpoint per closed segment is needed".into());
        }
        // Every release is looked up before any proof is checked.
        let found = self
            .0
            .iter()
            .map(|step| Self::release(step, releases))
            .collect::<Result<Vec<_>, _>>()?;
        let mut anchors = Anchors::genesis(genesis)?;
        for ((step, release), object) in closed.iter().zip(&found).zip(closings) {
            let checkpoint = check_network(release, genesis, &anchors, object)?;
            step.check_closing(&checkpoint)?;
            anchors = checkpoint.close()?;
        }
        debug_assert_eq!(anchors.segment, last.segment);
        Ok((anchors, found[found.len() - 1]))
    }
}

impl Step {
    fn check_closing(&self, checkpoint: &Checkpoint) -> Result<(), String> {
        match self.closing {
            Some(state) if state != checkpoint.network.encode() => {
                Err("schedule: the segment is not closed with the pinned network state".into())
            }
            _ => Ok(()),
        }
    }
}

/// Final check of a network checkpoint in the last segment of the schedule. `objects` has
/// one network object per segment: the closing checkpoints, then the checkpoint asked for.
pub fn check_chain(
    genesis: &Genesis,
    schedule: &Schedule,
    releases: &[&Release],
    objects: &[&[u8]],
) -> Result<Checkpoint, String> {
    let (last, closings) = objects.split_last().ok_or("no object")?;
    let (anchors, release) = schedule.anchors(genesis, releases, closings)?;
    let checkpoint = check_network(release, genesis, &anchors, last)?;
    schedule.0[schedule.0.len() - 1].check_closing(&checkpoint)?;
    Ok(checkpoint)
}

/// Final check of one shard's history in the last segment of the schedule: the closing
/// checkpoints of the earlier segments, then the history object.
pub fn check_chain_history(
    genesis: &Genesis,
    schedule: &Schedule,
    releases: &[&Release],
    closings: &[&[u8]],
    shard: Shard,
    object: &[u8],
) -> Result<State, String> {
    let (anchors, release) = schedule.anchors(genesis, releases, closings)?;
    check_history(release, genesis, &anchors, shard, object)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checkpoint(segment: u32) -> Checkpoint {
        Checkpoint {
            genesis: [0; 32],
            segment,
            ends: vec![],
            network: NetworkState {
                shards: 0,
                digest: [0; 32],
            },
        }
    }

    /// The last segment number cannot be closed; the one before it can.
    #[test]
    fn closing_stops_at_the_last_segment() {
        assert_eq!(
            checkpoint(MAX_SEGMENT - 1).close().unwrap().segment(),
            MAX_SEGMENT
        );
        assert!(checkpoint(MAX_SEGMENT).close().is_err());
        assert!(checkpoint(u32::MAX).close().is_err());
    }

    fn step(segment: u32) -> Step {
        Step {
            segment,
            specification: *b"unicity-join-v2",
            pin: [0; 32],
            closing: None,
        }
    }

    #[test]
    fn schedule_numbers() {
        assert!(Schedule::new(vec![]).is_err());
        assert!(Schedule::new(vec![step(0)]).is_ok());
        assert!(Schedule::new(vec![step(0), step(1), step(2)]).is_ok());
        assert!(Schedule::new(vec![step(1)]).is_err());
        assert!(Schedule::new(vec![step(0), step(2)]).is_err());
        assert!(Schedule::new(vec![step(0), step(0)]).is_err());
    }

    #[test]
    fn object_limits() {
        let state = zero_state(Shard::from_bytes(&[0x80]).unwrap());
        assert!(HistoryObject::new(HistoryRole::Unchanged, &state, 0, vec![]).is_ok());
        assert!(HistoryObject::new(HistoryRole::Unchanged, &state, 1, vec![]).is_err());
        assert!(HistoryObject::new(HistoryRole::Join, &state, 2, vec![0; MAX_PROOF_BYTES]).is_ok());
        assert!(
            HistoryObject::new(HistoryRole::Join, &state, 2, vec![0; MAX_PROOF_BYTES + 1]).is_err()
        );
        assert!(HistoryObject::new(HistoryRole::Join, &state, MAX_WEIGHT, vec![0]).is_ok());
        assert!(HistoryObject::new(HistoryRole::Join, &state, MAX_WEIGHT + 1, vec![0]).is_err());
        assert!(NetworkObject::new(NetworkRole::Unchanged, &[], 0, vec![]).is_err());
        assert!(NetworkObject::new(NetworkRole::Unchanged, &[state], 0, vec![]).is_ok());
        // Longest objects: 109 + 2^20 and 17 + 96 * 2^16 + 2^20 bytes.
        let history =
            HistoryObject::new(HistoryRole::Join, &state, 2, vec![0; MAX_PROOF_BYTES]).unwrap();
        assert_eq!(history.encode().len(), 1_048_685);
        let network = NetworkObject::new(
            NetworkRole::Join,
            &vec![state; MAX_SHARDS],
            2,
            vec![0; MAX_PROOF_BYTES],
        )
        .unwrap();
        assert_eq!(network.encode().len(), 7_340_049);
    }
}
