// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// UNSAFETY: Defining and implementing from_slice_unchecked.
#![expect(unsafe_code)]

//! Wrappers around possibly misaligned `[u8]` buffers containing UCS-2 LE data.

use std::fmt;
use thiserror::Error;

/// Errors which may occur while parsing UCS-2
#[derive(Debug, Error)]
pub enum Ucs2ParseError {
    /// buffer's length was not a multiple of 2
    #[error("buffer's length was not a multiple of 2")]
    NotMultiple2,
    /// buffer did not contain a null terminator
    #[error("buffer did not contain a null terminator")]
    MissingNullTerm,
}

/// Wrapper around `Vec<u8>` containing a valid null-terminated UCS-2 LE string.
///
/// **This type is not FFI compatible with `*const u16`!**
///
/// Because `Ucs2LeVec` uses a `[u8]` as the backing data type (as opposed to a
/// `[u16]`), the data is **not** guaranteed to be `u16` aligned!
///
/// DEVNOTE: While we want `Ucs2LeSlice` to be backed by a `[u8]`, `Ucs2LeVec`
/// should likely get switched over to a `Vec<u16>`, so we can get proper `u16`
/// alignment. Note that in this case, we could use a bit of (trivially save)
/// `unsafe` code to impl `Deref<Target = Ucs2LeSlice>` by reinterpretting the
/// `Vec<u16>` as a `&[u8]`, so there wouldn't be any major ergonomic hit.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ucs2LeVec(Vec<u8>);

impl Ucs2LeVec {
    /// Validate that the provided `Vec<u8>` is a valid null-terminated UCS-2 LE
    /// string, truncating the slice to the position of the first null u16.
    pub fn from_vec_with_nul(mut buf: Vec<u8>) -> Result<Ucs2LeVec, Ucs2ParseError> {
        let slice = Ucs2LeSlice::from_slice_with_nul(&buf)?;
        // SAFETY: `from_slice_with_nul` performs the truncation on a slice-view
        // of the buf, so using that slice to truncate the buffer is ok.
        buf.truncate(slice.0.len());
        Ok(Ucs2LeVec(buf))
    }

    /// Consume self, returning the underlying raw `Vec<u8>`
    pub fn into_inner(self) -> Vec<u8> {
        self.0
    }
}

impl Default for Ucs2LeVec {
    fn default() -> Ucs2LeVec {
        let s: &Ucs2LeSlice = Default::default();
        s.to_ucs2_le_vec()
    }
}

impl fmt::Debug for Ucs2LeVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.as_ref(), f)
    }
}

impl fmt::Display for Ucs2LeVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.as_ref(), f)
    }
}

impl AsRef<Ucs2LeSlice> for Ucs2LeVec {
    fn as_ref(&self) -> &Ucs2LeSlice {
        // SAFETY: Ucs2LeVec can only contain valid UCS-2 data
        unsafe { Ucs2LeSlice::from_slice_unchecked(&self.0) }
    }
}

impl std::ops::Deref for Ucs2LeVec {
    type Target = Ucs2LeSlice;

    fn deref(&self) -> &Ucs2LeSlice {
        self.as_ref()
    }
}

impl std::borrow::Borrow<Ucs2LeSlice> for Ucs2LeVec {
    fn borrow(&self) -> &Ucs2LeSlice {
        self.as_ref()
    }
}

impl<'a> From<&'a Ucs2LeSlice> for std::borrow::Cow<'a, Ucs2LeSlice> {
    fn from(val: &'a Ucs2LeSlice) -> Self {
        std::borrow::Cow::Borrowed(val)
    }
}

impl From<Ucs2LeVec> for std::borrow::Cow<'_, Ucs2LeSlice> {
    fn from(val: Ucs2LeVec) -> Self {
        std::borrow::Cow::Owned(val)
    }
}

impl<'a> From<&'a str> for Ucs2LeVec {
    fn from(s: &'a str) -> Ucs2LeVec {
        let s = s
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<u8>>();
        // SAFETY: UTF-8 str has been converted into a valid null-terminated UCS-2 Le string
        Ucs2LeVec(s)
    }
}

impl From<String> for Ucs2LeVec {
    fn from(s: String) -> Ucs2LeVec {
        Ucs2LeVec::from(s.as_str())
    }
}

/// Wrapper around `[u8]` containing a valid null-terminated UCS-2 LE string.
///
/// **This type is not FFI compatible with `*const u16`!**
///
/// Because `Ucs2LeSlice` uses a `[u8]` as the backing data type (as opposed to
/// a `[u16]`), the data is **not** guaranteed to be `u16` aligned!
///
/// # Example
///
/// ```
/// # use ucs2::Ucs2LeSlice;
/// let raw = [b'O', 0, b'K', 0, 0, 0];
/// let s = Ucs2LeSlice::from_slice_with_nul(&raw).unwrap();
/// assert_eq!(s.as_bytes().len(), raw.len());
/// assert_eq!(s.to_string(), "OK");
/// ```
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ucs2LeSlice([u8]);

impl<'a> Default for &'a Ucs2LeSlice {
    fn default() -> &'a Ucs2LeSlice {
        // SAFETY: &[0, 0] is a valid null-terminated UCS-2 LE string.
        unsafe { Ucs2LeSlice::from_slice_unchecked(&[0, 0]) }
    }
}

impl Ucs2LeSlice {
    /// Validate that the provided `&[u8]` is a valid null-terminated UCS-2 LE
    /// string, truncating the slice to the position of the first null u16.
    pub fn from_slice_with_nul(buf: &[u8]) -> Result<&Ucs2LeSlice, Ucs2ParseError> {
        if !buf.len().is_multiple_of(2) {
            return Err(Ucs2ParseError::NotMultiple2);
        }

        // Unlike UTF-8 or UTF-16, UCS-2 doesn't require any complex semantic
        // validation, as all values from 0 to 0xFFFF are valid codepoints.

        match buf.as_chunks().0.iter().position(|c| *c == [0, 0]) {
            None => Err(Ucs2ParseError::MissingNullTerm),
            // SAFETY: buf has been validated to contain valid data
            Some(idx) => Ok(unsafe { Ucs2LeSlice::from_slice_unchecked(&buf[..(idx + 1) * 2]) }),
        }
    }

    /// Create a `Ucs2LeSlice` from a raw `&[u8]` without performing any
    /// validation.
    ///
    /// # Safety
    ///
    /// Callers must ensure that the buf has a length that is a multiple of 2,
    /// contains valid UCS-2 codepoints, and terminates with a single null u16.
    unsafe fn from_slice_unchecked(buf: &[u8]) -> &Ucs2LeSlice {
        // SAFETY: caller has maintained invariants, and `Ucs2LeSlice` has the
        // same representation as [u8]
        unsafe { std::mem::transmute(buf) }
    }

    /// View the underlying data as raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// View the underlying data as raw bytes, without the trailing null `u16`.
    pub fn as_bytes_without_nul(&self) -> &[u8] {
        self.0.strip_suffix(&[0, 0]).unwrap()
    }

    /// Copies `self` into a new [`Ucs2LeVec`].
    pub fn to_ucs2_le_vec(&self) -> Ucs2LeVec {
        Ucs2LeVec(self.0.to_vec())
    }

    fn to_string_inner(&self) -> String {
        // TODO: this isn't strictly correct, since UCS-2 handles chars in the
        // surragate range (0xD800–0xDFFF) differently from UTF-16.
        //
        // Properly converting UCS-2 to UTF-8/16 is a bit more subtle, and
        // handling this properly will require a PR in its own right.
        let units = self.0.as_chunks().0.iter().map(|&c| u16::from_le_bytes(c));
        char::decode_utf16(units.take_while(|&c| c != 0))
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect()
    }
}

impl ToOwned for Ucs2LeSlice {
    type Owned = Ucs2LeVec;

    fn to_owned(&self) -> Ucs2LeVec {
        self.to_ucs2_le_vec()
    }
}

impl fmt::Debug for Ucs2LeSlice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.to_string_inner(), f)
    }
}

impl fmt::Display for Ucs2LeSlice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.to_string_inner(), f)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use test_with_tracing::test;

    // Test: Parse a misaligned BMP name through owned, borrowed, and Cow forms.
    // Expected: The first code-unit NUL terminates the view; exact bytes survive
    //       ownership, and borrowing never copies the source storage.
    #[test]
    fn misaligned_bmp_names_preserve_bytes_across_ownership_forms() {
        use std::borrow::{Borrow, Cow};
        let raw = [0xcc, b'A', 0, 0xa9, 0x03, 0, 0x01, 0, 0, b'X', 0];
        let slice = Ucs2LeSlice::from_slice_with_nul(&raw[1..]).unwrap();
        let expected = &[b'A', 0, 0xa9, 0x03, 0, 0x01, 0, 0];
        assert_eq!(slice.as_bytes(), expected);
        assert_eq!(slice.as_bytes().as_ptr(), raw[1..].as_ptr());
        assert_eq!(slice.as_bytes_without_nul(), &expected[..6]);
        let borrowed: Cow<'_, Ucs2LeSlice> = slice.into();
        assert!(matches!(borrowed, Cow::Borrowed(value) if std::ptr::eq(value, slice)));
        let owned = slice.to_owned();
        assert_eq!(owned.as_ref(), slice);
        assert_ne!(owned.as_bytes().as_ptr(), slice.as_bytes().as_ptr());
        let map = std::collections::BTreeMap::from([(owned.clone(), 42)]);
        assert_eq!(map.get(slice), Some(&42));
        assert!(std::ptr::eq(
            <Ucs2LeVec as Borrow<Ucs2LeSlice>>::borrow(&owned),
            owned.as_ref()
        ));
        let cow: Cow<'_, Ucs2LeSlice> = owned.into();
        assert!(matches!(cow, Cow::Owned(_)));
        assert_eq!(cow.into_owned().into_inner(), expected);
        assert_eq!(
            Ucs2LeVec::from_vec_with_nul(raw[1..].to_vec())
                .unwrap()
                .into_inner(),
            expected
        );
    }

    // Test: Convert BMP text and defaults through constructors and formatting.
    // Expected: Exact LE bytes and a terminal NUL survive; Display is text,
    //       and Debug uses escaped quoted text.
    #[test]
    fn string_defaults_and_formatting_preserve_bmp_names() {
        let text = "A\u{03a9}\u{0100}\n\"";
        let owned = Ucs2LeVec::from(text);
        assert_eq!(
            owned.as_bytes(),
            &[65, 0, 0xa9, 3, 0, 1, 10, 0, 34, 0, 0, 0]
        );
        assert_eq!(Ucs2LeVec::from(text.to_owned()), owned);
        assert_eq!(format!("{owned}"), text);
        assert_eq!(format!("{}", owned.as_ref()), text);
        assert_eq!(format!("{owned:?}"), format!("{text:?}"));
        assert_eq!(format!("{:?}", owned.as_ref()), format!("{text:?}"));
        let empty = Ucs2LeVec::default();
        let empty_slice: &Ucs2LeSlice = Default::default();
        assert_eq!(empty.as_bytes(), &[0, 0]);
        assert_eq!(empty.as_ref(), empty_slice);
        assert_eq!(empty.as_bytes_without_nul(), &[]);
        assert_eq!(empty.to_string(), "");
        assert_eq!(empty_slice.to_ucs2_le_vec().into_inner(), vec![0, 0]);
    }

    // Test: Feed owned parsing an empty, unterminated, or odd-length byte buffer.
    // Expected: The precise structural error survives, including rejecting odd
    //       trailing bytes after an apparent terminator.
    #[test]
    fn owned_parsing_preserves_structural_errors() {
        for bytes in [vec![], vec![65, 0]] {
            assert!(matches!(
                Ucs2LeVec::from_vec_with_nul(bytes),
                Err(Ucs2ParseError::MissingNullTerm)
            ));
        }
        for bytes in [vec![0], vec![0, 0, 1]] {
            assert!(matches!(
                Ucs2LeVec::from_vec_with_nul(bytes),
                Err(Ucs2ParseError::NotMultiple2)
            ));
        }
    }

    fn str_to_utf16_buf(s: &str) -> Vec<u8> {
        // TODO: This _technically_ incorrect, and will result in wonky behavior
        // if the string contains a code point outside of the Basic Multilingual
        // Plane (i.e: 0x0000-0xffff)
        //
        // Wonky != Invalid, since technically, UCS-2 doesn't have any "invalid"
        // values...
        //
        // In any case, this is test code, and we aren't using any funky chars
        // here, so it's not _super_ important.
        //
        // Too bad UEFI doesn't support proper UTF-16... imagine if we could use
        // Emoji as nvram variable names 👀
        s.encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<u8>>()
    }

    // Test: Parse a helper-encoded ASCII name with its terminal NUL.
    // Expected: Every literal LE byte survives, including the terminator.
    #[test]
    fn smoke() {
        let s8 = "hello!\0";

        let s16 = str_to_utf16_buf(s8);
        let s16 = Ucs2LeSlice::from_slice_with_nul(&s16).unwrap();
        assert_eq!(s16.as_bytes().len(), s8.len() * 2);
        assert_eq!(s16.as_bytes(), b"h\0e\0l\0l\0o\0!\0\0\0");
        assert_eq!(s16.to_string(), "hello!");
        assert_eq!(
            s16.as_bytes().chunks_exact(2).last(),
            Some([0u8, 0].as_ref())
        )
    }

    // Test: Parse helper-encoded text containing a middle NUL and trailing text.
    // Expected: The view equals the independently encoded terminated prefix.
    #[test]
    fn interior_middle_null() {
        let s8 = "hello!\0extra";
        let s8_expected = "hello!\0";

        let s16 = str_to_utf16_buf(s8);
        let s16_expected = str_to_utf16_buf(s8_expected);

        let s16 = Ucs2LeSlice::from_slice_with_nul(&s16).unwrap();
        let s16_expected = Ucs2LeSlice::from_slice_with_nul(&s16_expected).unwrap();

        assert_eq!(s16, s16_expected)
    }

    // Test: Parse a helper-encoded empty terminated string.
    // Expected: The view retains exactly the two-byte NUL code unit.
    #[test]
    fn zero_len() {
        let s8 = "\0";

        let s16 = str_to_utf16_buf(s8);
        let s16 = Ucs2LeSlice::from_slice_with_nul(&s16).unwrap();
        assert_eq!(s16.as_bytes().len(), 2);
        assert_eq!(s16.as_bytes(), [0u8, 0].as_ref())
    }

    // Test: Append an odd trailing byte to a helper-encoded terminated name.
    // Expected: The parser rejects the whole buffer with NotMultiple2.
    #[test]
    fn not_multiple_2() {
        let s8 = "so close!\0";

        let mut s16 = str_to_utf16_buf(s8);
        s16.push(0);

        let res = Ucs2LeSlice::from_slice_with_nul(&s16);
        assert!(matches!(res, Err(Ucs2ParseError::NotMultiple2)))
    }

    // Test: Parse helper-encoded ASCII text without a terminal NUL.
    // Expected: The parser reports MissingNullTerm rather than accepting text.
    #[test]
    fn missing_null_term() {
        let s8 = "so close!";

        let s16 = str_to_utf16_buf(s8);
        let res = Ucs2LeSlice::from_slice_with_nul(&s16);
        assert!(matches!(res, Err(Ucs2ParseError::MissingNullTerm)))
    }

    // Test: Encode supplementary text through the existing string adapter.
    // Expected: Literal UTF-16LE surrogate-pair bytes and displayed text survive.
    #[test]
    fn from_str_encodes_little_endian_with_null() {
        let s = Ucs2LeVec::from("hi\u{1f680}");
        assert_eq!(
            s.as_bytes(),
            [b'h', 0, b'i', 0, 0x3d, 0xd8, 0x80, 0xde, 0, 0]
        );
        assert_eq!(s.to_string(), "hi\u{1f680}");
    }

    // Test: Format a high surrogate interrupted by a BMP character.
    // Expected: Display and Debug replace only the orphan, preserving its peers.
    #[test]
    fn display_replaces_unpaired_surrogates() {
        let raw = [b'a', 0, 0x00, 0xd8, b'b', 0, 0, 0];
        let s = Ucs2LeSlice::from_slice_with_nul(&raw).unwrap();
        assert_eq!(s.to_string(), "a\u{fffd}b");
        assert_eq!(format!("{s:?}"), "\"a\u{fffd}b\"");
    }

    // Test: Parse a NUL byte pair spanning two nonzero LE code units.
    // Expected: Only a code-unit-aligned NUL terminates the borrowed/owned name;
    //       cross-boundary zero bytes alone cannot terminate an invalid buffer.
    #[test]
    fn nul_detection_respects_code_unit_boundaries() {
        let raw = [0xcc, 0x41, 0, 0, 1, 0, 0, 0x42, 0, 0xdd];
        let slice = Ucs2LeSlice::from_slice_with_nul(&raw[1..9]).unwrap();
        assert_eq!(slice.as_bytes(), &[0x41, 0, 0, 1, 0, 0]);
        assert_eq!(slice.to_string(), "A\u{0100}");
        assert_eq!(
            Ucs2LeVec::from_vec_with_nul(raw[1..9].to_vec())
                .unwrap()
                .into_inner(),
            [0x41, 0, 0, 1, 0, 0]
        );
        assert!(matches!(
            Ucs2LeSlice::from_slice_with_nul(&[0x41, 0, 0, 1]),
            Err(Ucs2ParseError::MissingNullTerm)
        ));
    }

    // Test: Parse borrowed empty, odd, and even unterminated buffers.
    // Expected: Odd length wins even after an early NUL; empty/even buffers
    //       without a complete NUL code unit report MissingNullTerm.
    #[test]
    fn borrowed_parsing_preserves_structural_errors() {
        for bytes in [&[0][..], &[0, 0, 0x41][..], &[0x41, 0, 0][..]] {
            assert!(matches!(
                Ucs2LeSlice::from_slice_with_nul(bytes),
                Err(Ucs2ParseError::NotMultiple2)
            ));
        }
        for bytes in [&[][..], &[0x41, 0][..], &[0, 1][..]] {
            assert!(matches!(
                Ucs2LeSlice::from_slice_with_nul(bytes),
                Err(Ucs2ParseError::MissingNullTerm)
            ));
        }
    }

    // Test: Copy a borrowed name, then overwrite its original backing buffer.
    // Expected: ToOwned, explicit copying, and clone retain the exact original
    //       name without its trailing peer data after source storage changes.
    #[test]
    fn owned_copies_survive_source_overwrite() {
        let mut raw = [0x41, 0, 0xa9, 3, 0, 0, 0x42, 0];
        let (owned, copied, cloned) = {
            let slice = Ucs2LeSlice::from_slice_with_nul(&raw).unwrap();
            let owned = slice.to_owned();
            let cloned = owned.clone();
            (owned, slice.to_ucs2_le_vec(), cloned)
        };
        raw.fill(0xcc);
        assert_eq!(raw, [0xcc; 8]);
        for name in [owned, copied, cloned] {
            assert_eq!(name.as_bytes_without_nul(), &[0x41, 0, 0xa9, 3]);
            assert_eq!(name.to_string(), "A\u{03a9}");
            assert_eq!(name.into_inner(), [0x41, 0, 0xa9, 3, 0, 0]);
        }
    }

    // Test: Decode BMP boundary values, a low orphan, and a terminal high orphan.
    // Expected: Non-surrogate BMP values survive; each orphan becomes one
    //       replacement character without losing adjacent text.
    #[test]
    fn display_preserves_bmp_boundaries_around_orphan_surrogates() {
        let raw = [
            0xff, 0xd7, 0, 0xe0, 0xff, 0xff, 0, 0xdc, 0x41, 0, 0xff, 0xdb, 0, 0,
        ];
        let slice = Ucs2LeSlice::from_slice_with_nul(&raw).unwrap();
        assert_eq!(
            slice.to_string(),
            "\u{d7ff}\u{e000}\u{ffff}\u{fffd}A\u{fffd}"
        );
        assert_eq!(
            slice.to_owned().to_string(),
            "\u{d7ff}\u{e000}\u{ffff}\u{fffd}A\u{fffd}"
        );
    }
}
