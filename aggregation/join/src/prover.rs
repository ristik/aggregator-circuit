//! The prover's side of a release: its five circuits and the proofs made with them.

use crate::DIGEST;
use crate::circuit::{Builder, Outer, Prepared, key_of, outer_config};
use crate::node::{Host, Input, Join, MergeLeaf, Template, list_digest};
use crate::profile::{
    END, KIND, KIND_SHARDS, Key, Layout, MAX_SHARDS, Profile, Statement, check_specification,
    context,
};
use crate::release::{
    HistoryObject, HistoryRole, Manifest, NetworkObject, NetworkRole, Release, describe,
};
use crate::wrap::Wrap;
use crate::{Challenge, F};
use history::{Genesis, State};
use p3_circuit::ExprId;
use p3_circuit_prover::{BatchStarkProof, CircuitVerifier};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_recursion::artifact::{ArtifactLimits, PortableArtifactExport};
use span::adapter;

pub(crate) const ZERO: Key = [F::ZERO; DIGEST];

/// The circuit a proof was made with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Wrap(Layout),
    MergeLeaf,
    Join,
}

/// A proof of the release with the 93 elements it stands for.
pub struct Proof {
    pub(crate) role: Role,
    pub(crate) proof: BatchStarkProof<Outer>,
    pub(crate) statement: Statement,
}

impl Proof {
    pub fn role(&self) -> Role {
        self.role
    }

    pub fn statement(&self) -> &Statement {
        &self.statement
    }
}

/// The circuits of a release. Building them takes seconds and some gigabytes of memory.
pub struct Prover {
    pub(crate) profile: Profile,
    pub(crate) wraps: Vec<Wrap>,
    pub(crate) merge_leaf: MergeLeaf,
    pub(crate) join: Join,
    key: Key,
}

impl Prover {
    /// Build the circuits of a profile. Every table must get the height the profile names.
    pub fn new(profile: Profile) -> Result<Self, String> {
        Self::build(profile, |_, _| ())
    }

    /// The circuits of a loaded release; an error if this source builds others.
    pub fn for_release(release: &Release) -> Result<Self, String> {
        let prover = Self::new(*release.profile())?;
        if prover.manifest()?.id() != release.id() {
            return Err("this source does not build the circuits of the release".into());
        }
        Ok(prover)
    }

    /// `edit` is applied to every wrap, see `Wrap::new`.
    pub(crate) fn build(
        profile: Profile,
        edit: fn(&mut Builder, &mut [ExprId]),
    ) -> Result<Self, String> {
        check_specification(profile.specification)?;
        let mut wraps = vec![];
        let mut sample = None;
        for layout in 0..Layout::ALL.len() {
            let opened = adapter::sample(layout).map_err(|e| format!("span sample: {e:?}"))?;
            let layout = adapter::layout(layout).map_err(|e| format!("{e:?}"))?;
            let outer = outer_config(profile.outer)?;
            wraps.push(Wrap::new(
                &layout,
                layout.tables,
                &opened,
                outer,
                profile.packing(),
                edit,
            )?);
            sample = Some(opened);
        }
        // A wrap proof lends its shape to the circuits that check proofs of the release.
        let largest = &wraps[wraps.len() - 1];
        let (proof, statement) = largest.prove(&sample.expect("three layouts"), ZERO, ZERO)?;
        let template = Template {
            verifier: &largest.prepared.verifier,
            proof: &proof,
            stated: statement.digest(),
        };
        let mut pinned = wraps
            .iter()
            .map(|w| key_of(&w.prepared.verifier))
            .collect::<Vec<_>>();
        let merge_leaf = MergeLeaf::new(
            &template,
            &pinned,
            outer_config(profile.outer)?,
            profile.packing(),
        )?;
        pinned.push(key_of(&merge_leaf.prepared.verifier));
        let join = Join::new(
            &template,
            &pinned,
            outer_config(profile.outer)?,
            profile.packing(),
        )?;
        let prover = Self {
            profile,
            wraps,
            merge_leaf,
            key: key_of(&join.prepared.verifier),
            join,
        };
        for circuit in prover.circuits() {
            let relation = circuit.verifier.relation();
            let operations = relation.non_primitives().iter().map(|e| e.op_type());
            if relation.trace_degree_bits() != profile.heights
                || operations.ne(&Profile::operations())
            {
                return Err("a circuit does not have the tables of the profile".into());
            }
        }
        Ok(prover)
    }

    /// Wraps in layout order, merge leaf, join.
    pub(crate) fn circuits(&self) -> impl Iterator<Item = &Prepared> {
        let wraps = self.wraps.iter().map(|w| &w.prepared);
        wraps.chain([&self.merge_leaf.prepared, &self.join.prepared])
    }

    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    /// The key every statement carries: the key of the join.
    pub fn key(&self) -> Key {
        self.key
    }

    pub fn manifest(&self) -> Result<Manifest, String> {
        let circuits = self
            .circuits()
            .map(|c| describe(&c.verifier))
            .collect::<Result<Vec<_>, _>>()?;
        let (wraps, last) = circuits.split_at(Layout::ALL.len());
        Ok(Manifest::new(&self.profile, wraps, &last[0], &last[1]))
    }

    /// The context of a segment of a network's history.
    pub fn context(&self, genesis: &Genesis, segment: u32) -> Result<Key, String> {
        context(self.profile.specification, &genesis.digest(), segment)
    }

    pub(crate) fn verifier(&self, role: Role) -> &CircuitVerifier<Outer> {
        match role {
            Role::Wrap(layout) => &self.wraps[layout.index()].prepared.verifier,
            Role::MergeLeaf => &self.merge_leaf.prepared.verifier,
            Role::Join => &self.join.prepared.verifier,
        }
    }

    /// `proof` as a child of a circuit with `pinned` pinned keys: the wraps, for the join
    /// also the merge leaf. A join proof is a child under the carried key.
    pub(crate) fn input<'a>(&'a self, proof: &'a Proof, pinned: usize) -> Input<'a> {
        let verifier = self.verifier(proof.role);
        let stated = proof.statement.digest();
        let chosen = match proof.role {
            Role::Wrap(layout) => layout.index(),
            Role::MergeLeaf => Layout::ALL.len(),
            Role::Join => pinned,
        };
        Input {
            proof: &proof.proof,
            stated,
            key: verifier,
            selectors: (0..=pinned).map(|i| i == chosen).collect(),
            host: Host {
                verifier,
                proof: &proof.proof,
                stated,
            },
        }
    }

    /// Wrap the proof of a span of changes that leads from `start` to `end`.
    pub fn wrap(
        &self,
        span: &[u8],
        start: State,
        end: State,
        context: Key,
    ) -> Result<Proof, String> {
        let opened = adapter::open(span, start, end).map_err(|e| format!("span proof: {e:?}"))?;
        let (proof, statement) = self.wraps[opened.layout].prove(&opened, context, self.key)?;
        Ok(Proof {
            role: Role::Wrap(Layout::ALL[opened.layout]),
            proof,
            statement,
        })
    }

    /// Join two spans of one shard, or two parts of the list of changed shards. The right
    /// one starts where the left one ends.
    pub fn join(&self, left: &Proof, right: &Proof) -> Result<Proof, String> {
        let own = Join::own_inputs(&left.statement, &right.statement);
        let own = own.into_iter().map(Challenge::from).collect::<Vec<_>>();
        let pinned = Layout::ALL.len() + 1;
        let (left, right) = (self.input(left, pinned), self.input(right, pinned));
        let (proof, statement) = self.join.prove(&left, &right, &own)?;
        Ok(Proof {
            role: Role::Join,
            proof,
            statement,
        })
    }

    /// Join all proofs from left to right. One proof is returned as it is.
    pub fn join_all(&self, proofs: impl IntoIterator<Item = Proof>) -> Result<Proof, String> {
        let mut proofs = proofs.into_iter();
        let first = proofs.next().ok_or("nothing to join")?;
        proofs.try_fold(first, |left, right| self.join(&left, &right))
    }

    /// The history of one shard as entry `position` of the list of changed shards, after
    /// the entries with the digest `digest_in`.
    pub fn merge_leaf(
        &self,
        history: &Proof,
        position: u32,
        digest_in: Key,
    ) -> Result<Proof, String> {
        let input = match history.role {
            Role::MergeLeaf => return Err("a merge leaf takes the history of a shard".into()),
            _ => self.input(history, Layout::ALL.len()),
        };
        let (proof, statement) =
            self.merge_leaf
                .prove(&input, &history.statement, position, digest_in)?;
        Ok(Proof {
            role: Role::MergeLeaf,
            proof,
            statement,
        })
    }

    /// One merge leaf per changed shard. The histories are given in the order of the scheme.
    pub fn list(&self, histories: &[&Proof]) -> Result<Vec<Proof>, String> {
        if histories.len() > MAX_SHARDS {
            return Err("a list has at most 2^16 entries".into());
        }
        let mut digest = ZERO;
        let step = |(position, history): (u32, &&Proof)| {
            let leaf = self.merge_leaf(history, position, digest)?;
            digest = list_digest(&leaf.statement);
            Ok(leaf)
        };
        (0..).zip(histories).map(step).collect()
    }

    /// The list of changed shards with `history` as one more entry, by a merge leaf and, unless
    /// it is the first entry, a join.
    pub fn append(&self, list: Option<&Proof>, history: &Proof) -> Result<Proof, String> {
        let Some(list) = list else {
            return self.merge_leaf(history, 0, ZERO);
        };
        let end = list.statement.elements();
        if end[KIND] != F::from_u32(KIND_SHARDS) {
            return Err("not a part of the list of changed shards".into());
        }
        let (position, digest) = (end[END].as_canonical_u32(), list_digest(&list.statement));
        self.join(list, &self.merge_leaf(history, position, digest)?)
    }

    pub(crate) fn encode(&self, proof: &Proof) -> Result<Vec<u8>, String> {
        self.verifier(proof.role)
            .encode_proof_artifact(&proof.proof, ArtifactLimits::default())
            .map_err(|e| format!("proof encoding: {e:?}"))
    }

    /// The final object for the history of one shard that ends in `end`.
    pub fn history_object(&self, history: &Proof, end: &State) -> Result<HistoryObject, String> {
        let role = match history.role {
            Role::Wrap(layout) => HistoryRole::Wrap(layout),
            Role::Join => HistoryRole::Join,
            Role::MergeLeaf => return Err("a merge leaf is no history of a shard".into()),
        };
        HistoryObject::new(role, end, history.statement.weight(), self.encode(history)?)
    }

    /// The final object for a network checkpoint: the end state of every shard in scheme
    /// order and the proof for the list of changed shards, if any shard changed.
    pub fn network_object(
        &self,
        list: Option<&Proof>,
        ends: &[State],
    ) -> Result<NetworkObject, String> {
        let Some(list) = list else {
            return NetworkObject::new(NetworkRole::Unchanged, ends, 0, vec![]);
        };
        let role = match list.role {
            Role::MergeLeaf => NetworkRole::MergeLeaf,
            Role::Join => NetworkRole::Join,
            Role::Wrap(_) => return Err("a wrap is no list of changed shards".into()),
        };
        NetworkObject::new(role, ends, list.statement.weight(), self.encode(list)?)
    }
}
