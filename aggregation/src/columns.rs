//! Columns of the History table, one layout for filling and for the constraints.
macro_rules! layout {
    ($($field:ident)*; $($array:ident[$n:literal])*) => {
        pub const WIDTH: usize = 0 $(+ { let _ = stringify!($field); 1 })* $(+ $n)*;

        #[derive(Clone, Copy, Debug)]
        pub struct Row<T> {
            $(pub $field: T,)*
            $(pub $array: [T; $n],)*
        }

        impl<T: Copy> Row<T> {
            pub fn read(cells: &[T]) -> Self {
                assert_eq!(cells.len(), WIDTH);
                let mut cells = cells.iter().copied();
                let mut next = || cells.next().unwrap();
                Self {
                    $($field: next(),)*
                    $($array: std::array::from_fn(|_| next()),)*
                }
            }

            pub fn append(&self, out: &mut Vec<T>) {
                out.extend([$(self.$field,)*]);
                $(out.extend(self.$array);)*
            }
        }
    };
}

layout!(
    // Kind of the pass, number of the change, its first row, last row of a boundary pass.
    open change close seq head finish
    // Inserted leaves. Inverses show that a value is not zero.
    n n_inv present root_inv diff_inv count_inv time_inv round_inv
    // Level of the peak list with its count bit, and the bits of the byte seen so far.
    level bit partial
    // The new peak is still being merged. A boundary pass hashes a peak.
    live take closing_take
    // Low bytes for messages at odd offsets, and message numbers of merge and pass.
    low_left low_right mid id
    // Peaks hashed so far, and the end of a list with an odd number of them.
    pop parity odd_end odd_length;
    // One-hot position, state from count to leaves, shard ID.
    pos[65] data[64] shard[33]
    // List digest at a boundary, round and time differences in a change.
    aux[32]
    // The two bytes checked on this row, carries of the sums.
    xbits[8] ybits[8] carries[8]
    // Leaves less changes at the start, with carries.
    gap[8] gap_carry[2]
    // Peak at this level, digest being merged, bytes not yet hashed.
    slot[16] acc[16] tail[5]
);
