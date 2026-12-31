#![forbid(unsafe_code)]

mod setup;
mod wire;

use native::Statement;
use p3_batch_stark::verify_batch;
#[cfg(feature = "compiled-setup")]
pub use setup::compiled;
pub use setup::{AirKind, Config, Rate, Setup, Shape, minimum_bytes};
pub use wire::encode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Statement,
    Profile,
    Layout,
    Encoding,
    InvalidProof,
    Internal,
}

/// The caller supplies the authenticated context and permitted rate.
/// Check the signed leaf count against the authenticated round before
/// converting it to `Statement::n` or any field element.
/// The empty transition has no proof bytes and preserves root presence.
pub fn verify(bytes: &[u8], statement: Statement, rate: Rate) -> Result<(), Error> {
    std::panic::catch_unwind(|| verify_with(bytes, statement, rate, Setup::cached))
        .map_err(|_| Error::Internal)?
}

fn verify_with<'a>(
    bytes: &[u8],
    statement: Statement,
    rate: Rate,
    setup_for: impl FnOnce(Shape) -> Result<&'a Setup, Error>,
) -> Result<(), Error> {
    if statement.n == 0 {
        return if bytes.is_empty() && statement.old == statement.new {
            Ok(())
        } else {
            Err(Error::Statement)
        };
    }
    let (shape, proof) = wire::decode(bytes, statement, rate)?;
    let setup = setup_for(shape)?;
    let public = setup.public_values(statement)?;
    verify_batch(
        &setup.config,
        &setup.airs,
        &proof,
        &public,
        &setup.data.common,
    )
    .map_err(|_| Error::InvalidProof)
}
