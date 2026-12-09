// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! The text of a PDF, flattened for indexing.
//!
//! `pdftotext` from poppler-utils does the parsing. It is already a deployment
//! dependency — `cloudillo_file::pdf` shells out to `pdfinfo` and `pdftoppm` for
//! page counts and thumbnails — so this costs one more binary in the image and no
//! crate that would have to parse untrusted PDFs inside a `#![forbid(unsafe_code)]`
//! tree.
//!
//! The input is a path, not a buffer: `pdftotext` wants a seekable input, so feeding
//! a PDF in on stdin while draining stdout is a pipe-buffer deadlock waiting to
//! happen. Materialising the blob is the caller's job, which also matches
//! `cloudillo_file::pdf`, where `get_pdf_info` and `generate_pdf_thumbnail` already
//! take a `&Path`.
//!
//! OCR is out of scope: an image-only scan yields no text and is left to be found
//! by its name and tags.

use std::ffi::OsStr;
use std::path::Path;

use cloudillo_types::prelude::*;
use cloudillo_types::run_tool::{ToolLimits, run_tool, tools_runnable};

use crate::text::{Acc, ExtractedText};

/// Largest PDF this extractor will hand to `pdftotext`.
///
/// Mirrors `html::MAX_INPUT_BYTES` and is much larger, because a PDF is a whole
/// document rather than one page fragment. The caller is expected to check the
/// stored size before materialising the blob — uploads run with `DefaultBodyLimit`
/// disabled, so a file this big exists — and the `metadata` check below is the
/// backstop for the paths that do not.
pub const MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;

/// Whether `pdftotext` can be run at all, probed once per process.
///
/// A missing binary, or a missing `prlimit` without the opt-out (which makes
/// [`run_tool`] refuse every run), is an operator condition, not a property of any one
/// PDF: without this the same failure would surface per file on every index run.
///
/// The probe goes through [`run_tool`] like every other spawn, and checks the exit
/// status rather than the spawn: under `prlimit` a missing binary is `prlimit` exiting
/// non-zero, not a spawn error. (poppler before ~0.90 exited 99 on `-v`; current
/// poppler exits 0.)
pub fn available() -> bool {
	static AVAILABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
	*AVAILABLE.get_or_init(|| {
		tools_runnable()
			&& run_tool("pdftotext", &[OsStr::new("-v")], &ToolLimits::PROBE)
				.is_ok_and(|out| out.stdout_ok())
	})
}

/// Output bytes read per indexed character before the child is killed.
///
/// Four is UTF-8's widest encoding; the rest is slack for the whitespace the
/// accumulator collapses, which costs bytes and no budget. Hitting the derived cap
/// only sets [`ExtractedText::truncated`], which is the honest answer for a document
/// that really does run past the budget.
const BYTES_PER_CHAR: usize = 8;
/// Floor under the derived cap, so a tiny `max_chars` still reads a whole page of
/// `pdftotext` preamble rather than cutting mid-word.
const MIN_OUTPUT_BYTES: usize = 64 * 1024;
/// Ceiling over it: [`ToolLimits::PDFTOTEXT`]'s cap. PDF content streams are
/// deflate-compressed, so a file inside [`MAX_INPUT_BYTES`] can expand to gigabytes of text.
const MAX_OUTPUT_BYTES: usize = ToolLimits::PDFTOTEXT.output_cap;

/// Output bytes worth reading for a `max_chars` budget.
///
/// Split out of [`extract_text`] so the clamp can be tested without poppler.
fn output_cap(max_chars: usize) -> usize {
	max_chars
		.saturating_mul(BYTES_PER_CHAR)
		.clamp(MIN_OUTPUT_BYTES, MAX_OUTPUT_BYTES)
}

/// Extract the text of the PDF at `path`.
///
/// `max_chars` bounds the answer in characters; the whole document is still parsed,
/// and reaching the budget sets [`ExtractedText::truncated`], as does the child
/// producing more than [`output_cap`] bytes for it.
///
/// Everything that is a permanent property of *this blob* comes back as
/// [`Error::ValidationError`], which callers treat as "index it without a body"
/// rather than retrying it forever: past [`MAX_INPUT_BYTES`], past the
/// [`ToolLimits::PDFTOTEXT`] deadline, or a non-zero `pdftotext` exit — which is what an
/// encrypted file, a damaged content stream, or something that is not really a PDF
/// produces. The operator conditions keep [`run_tool`]'s errors and fail loudly:
/// `ServiceUnavailable` when `prlimit` is missing without the opt-out, `Internal` when
/// the spawn fails. Callers gate on [`available`] first, which rules both out. (Under
/// `prlimit` a missing `pdftotext` is `prlimit` exiting non-zero, so it would read as a
/// `ValidationError` — hence the gate.)
///
/// The exit status is the whole diagnosis; `-q` suppresses poppler's chatter and
/// [`run_tool`] drains and drops stderr.
///
/// Blocking: it spawns a process and waits. Callers on the async runtime put it on the
/// worker pool.
///
/// Plain reading order, not `-layout` — column padding buys a tokenizer nothing. The
/// form feeds poppler writes between pages normalise away like any other whitespace.
pub fn extract_text(path: &Path, max_chars: usize) -> ClResult<ExtractedText> {
	if std::fs::metadata(path)?.len() > MAX_INPUT_BYTES as u64 {
		return Err(Error::ValidationError("PDF input exceeds the extraction limit".into()));
	}

	let args: [&OsStr; 5] =
		["-q".as_ref(), "-enc".as_ref(), "UTF-8".as_ref(), path.as_os_str(), "-".as_ref()];
	let limits = ToolLimits { output_cap: output_cap(max_chars), ..ToolLimits::PDFTOTEXT };
	let out = match run_tool("pdftotext", &args, &limits) {
		Err(Error::Timeout) => {
			return Err(Error::ValidationError("PDF extraction timed out".into()));
		}
		r => r?,
	};

	// Checked before the status, which is meaningless once the child was killed: what
	// was read is a valid prefix of the document's text.
	if out.truncated {
		let mut text = accumulate(&out.stdout, max_chars);
		text.truncated = true;
		return Ok(text);
	}
	// An overstay kill came after stdout's EOF: the text is whole.
	if !out.stdout_ok() {
		return Err(Error::ValidationError(format!(
			"pdftotext cannot read this PDF (exit {})",
			out.status.code().map_or_else(|| "signal".to_owned(), |c| c.to_string())
		)));
	}
	Ok(accumulate(&out.stdout, max_chars))
}

fn accumulate(out: &[u8], max_chars: usize) -> ExtractedText {
	// The buffer is cut at a *byte* cap, so its last character is usually split in
	// half; decoding that tail would put a U+FFFD in the index. Everything before the
	// break is valid UTF-8, which is what poppler wrote with `-enc UTF-8`.
	let valid = std::str::from_utf8(out).map_or_else(|e| e.valid_up_to(), |_| out.len());
	let mut acc = Acc::new(max_chars);
	acc.push(std::str::from_utf8(&out[..valid]).unwrap_or_default());
	acc.take()
}

#[cfg(test)]
mod tests {
	use super::*;

	/// One page, uncompressed content stream, literal text — see
	/// `tests/fixtures/hello.pdf`. Byte-exact: its xref entries are 20 bytes each,
	/// trailing space included, which is why `.gitattributes` marks it binary.
	const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/hello.pdf");

	/// The extraction tests need poppler. A machine without it skips them rather than
	/// failing the suite — `pdftotext` is a deployment dependency, not a build one — but
	/// says so on stdout, so a skip is never mistaken for a pass.
	fn skipped_without_poppler(test: &str) -> bool {
		let missing = !available();
		if missing {
			eprintln!("skipping {test}: pdftotext is not installed");
		}
		missing
	}

	#[test]
	fn an_oversized_pdf_is_refused_rather_than_parsed() {
		// Sparse: `set_len` allocates no blocks, and the size check comes before the
		// spawn, so this needs neither 64 MiB of disk nor poppler.
		let file = tempfile::NamedTempFile::new().expect("temp file");
		file.as_file().set_len(MAX_INPUT_BYTES as u64 + 1).expect("set_len");
		let result = extract_text(file.path(), 16);
		assert!(matches!(result, Err(Error::ValidationError(_))), "got {result:?}");
	}

	#[test]
	fn a_pdf_is_extracted_down_to_its_words() {
		if skipped_without_poppler("a_pdf_is_extracted_down_to_its_words") {
			return;
		}
		let out = extract_text(Path::new(FIXTURE), 16_000).expect("extracted");
		assert_eq!(out.text, "Arvizturo tukorfurogep");
		// The form feed poppler writes after the page normalised away with the rest of
		// the whitespace, and nothing was cut.
		assert!(!out.truncated);
	}

	#[test]
	fn a_budget_smaller_than_the_document_truncates_and_says_so() {
		if skipped_without_poppler("a_budget_smaller_than_the_document_truncates_and_says_so") {
			return;
		}
		let out = extract_text(Path::new(FIXTURE), 5).expect("extracted");
		assert_eq!(out.text, "Arviz");
		assert!(out.truncated);
	}

	#[test]
	fn something_that_is_not_a_pdf_is_a_permanent_property_of_the_blob() {
		if skipped_without_poppler(
			"something_that_is_not_a_pdf_is_a_permanent_property_of_the_blob",
		) {
			return;
		}
		// `ValidationError`, not `Internal`: the caller indexes the file without a body
		// and writes the stamp, rather than retrying this blob on every sweep.
		let file = tempfile::NamedTempFile::new().expect("temp file");
		std::fs::write(file.path(), b"not a pdf at all").expect("write");
		let result = extract_text(file.path(), 16_000);
		assert!(matches!(result, Err(Error::ValidationError(_))), "got {result:?}");
	}

	#[test]
	fn the_output_cap_follows_the_budget_between_its_floor_and_ceiling() {
		// A tiny budget still reads a whole page of preamble.
		assert_eq!(output_cap(1), MIN_OUTPUT_BYTES);
		// In between it tracks `max_chars`.
		let mid = MIN_OUTPUT_BYTES * 2 / BYTES_PER_CHAR + 1;
		assert_eq!(output_cap(mid), mid * BYTES_PER_CHAR);
		// And a budget past the ceiling — or one that would overflow the multiply —
		// stops there rather than wrapping.
		assert_eq!(output_cap(MAX_OUTPUT_BYTES), MAX_OUTPUT_BYTES);
		assert_eq!(output_cap(usize::MAX), MAX_OUTPUT_BYTES);
	}
}

// vim: ts=4
