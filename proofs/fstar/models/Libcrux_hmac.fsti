module Libcrux_hmac
#set-options "--fuel 0 --ifuel 1 --z3rlimit 15"
open Core_models
open FStar.Mul

/// `libcrux-hmac` 0.0.11.
/// <https://docs.rs/libcrux-hmac/0.0.11/libcrux_hmac/>
///
/// `authenticator.rs` calls `hmac` with `Algorithm::Sha256`.

/// The hash function an HMAC is taken over.
/// <https://docs.rs/libcrux-hmac/0.0.11/libcrux_hmac/enum.Algorithm.html>
///
/// Concrete, because the extraction names the `Sha256` constructor.
type t_Algorithm =
  | Algorithm_Sha256 : t_Algorithm
  | Algorithm_Sha384 : t_Algorithm
  | Algorithm_Sha512 : t_Algorithm
  | Algorithm_Sha3_224 : t_Algorithm
  | Algorithm_Sha3_256 : t_Algorithm
  | Algorithm_Sha3_384 : t_Algorithm
  | Algorithm_Sha3_512 : t_Algorithm

/// Compute an HMAC tag into `tag`, truncated to `tag`'s length if that is
/// shorter than the hash output.
/// <https://docs.rs/libcrux-hmac/0.0.11/libcrux_hmac/fn.hmac.html>
///
/// `tag` is a `&mut [u8]` out-parameter and the function returns `()`, so the
/// extraction returns the updated `tag`. The postcondition covers its length
/// only, which a callee cannot change; nothing is stated about the tag's
/// value. The crate panics if `key` or `data` exceed `u32::MAX`, which is not
/// modelled as a precondition.
val hmac (alg: t_Algorithm) (key data tag: t_Slice u8)
    : Prims.Pure (t_Slice u8)
      Prims.l_True
      (ensures
        fun tag_future ->
          let tag_future:t_Slice u8 = tag_future in
          Core_models.Slice.impl__len #u8 tag_future =. Core_models.Slice.impl__len #u8 tag)
