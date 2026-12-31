use history::{Chain, Digest, Entry, Genesis, Network, NetworkState, Shard, State, advance};
use sha2::{Digest as _, Sha256};

pub type Key = [u32; 8];
pub type Start = (u16, u32, Digest, u64, Vec<Vec<u8>>);
pub type Frontier = (Vec<u8>, Vec<Digest>);
pub type Change = (Vec<u8>, Vec<u8>);
pub type Public = [u8; 104];

pub fn genesis((network, partition, trust, time, ids): &Start) -> Genesis {
    let shards: Vec<_> = ids
        .iter()
        .map(|id| Shard::from_bytes(id).unwrap())
        .collect();
    Genesis::new(*network, *partition, *trust, &shards, 0, *time, [0; 32]).unwrap()
}

pub fn restore(g: &Genesis, saved: &[Frontier]) -> Vec<Chain> {
    assert_eq!(saved.len(), g.shards().len());
    g.shards()
        .iter()
        .zip(saved)
        .map(|(&shard, (bytes, peaks))| {
            let state = State::decode(bytes).unwrap();
            assert_eq!(state.shard, shard);
            Chain::resume(g, state, peaks).unwrap()
        })
        .collect()
}

pub fn public(key: Key, g: &Genesis, chains: &[Chain]) -> Public {
    let states: Vec<_> = chains.iter().map(Chain::state).collect();
    let network = Network::new(g, &states).unwrap().state();
    encode(key, g.digest(), network)
}

pub fn encode(key: Key, genesis: Digest, network: NetworkState) -> Public {
    let mut bytes = [0; 104];
    for (dst, word) in bytes[..32].as_chunks_mut::<4>().0.iter_mut().zip(key) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    bytes[32..64].copy_from_slice(&genesis);
    bytes[64..].copy_from_slice(&network.encode());
    bytes
}

pub fn digest(bytes: &Public) -> Digest {
    Sha256::digest(bytes).into()
}

pub fn apply(chains: &mut [Chain], (bytes, proof): &Change) {
    let entry = Entry::decode(bytes).unwrap();
    let index = chains
        .binary_search_by_key(&entry.shard, |chain| chain.state().shard)
        .unwrap();
    advance(&mut chains[index], &entry, proof).unwrap();
}
