// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! FFmpeg wrapper for video/audio processing.
//!
//! Provides functionality for:
//! - Probing media files (getting duration, resolution, codec info)
//! - Extracting frames for thumbnails (smart frame selection)
//! - Transcoding video to different qualities
//! - Extracting audio from video files

use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::path::Path;

use crate::prelude::*;
use cloudillo_types::run_tool::{ToolLimits, run_tool};

/// Demuxers ffmpeg/ffprobe may open, as `-format_whitelist` matches them (any one name of a
/// demuxer's comma list): mp4/mov/m4a/3gp, mkv/webm, avi, MPEG-TS/PS, ogg/opus, mp3, flac,
/// wav, raw aac, flv, asf/wmv. Playlist and indirection demuxers (hls, concat, image2, …)
/// are left out on purpose: they open further inputs named inside the upload.
const DEMUXERS: &str = "mov,matroska,avi,mpegts,mpeg,ogg,mp3,flac,wav,aac,flv,asf";

/// Input options placed before every `-i` (and ffprobe's input). The protocol whitelist alone
/// would still let a playlist demuxer read `file:` paths, hence the format whitelist.
const INPUT_WHITELIST: [&str; 4] =
	["-protocol_whitelist", "file,pipe", "-format_whitelist", DEMUXERS];

/// Video stream information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VideoStream {
	pub index: u32,
	pub codec: String,
	pub width: u32,
	pub height: u32,
	pub frame_rate: f64,
	pub bitrate: Option<u32>,
}

/// Audio stream information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AudioStream {
	pub index: u32,
	pub codec: String,
	pub channels: u32,
	pub sample_rate: u32,
	pub bitrate: Option<u32>,
}

/// Media file information from ffprobe
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaInfo {
	pub duration: f64,
	pub format: String,
	pub video_streams: Vec<VideoStream>,
	pub audio_streams: Vec<AudioStream>,
}

impl MediaInfo {
	/// Get the primary video stream (first one)
	pub fn primary_video(&self) -> Option<&VideoStream> {
		self.video_streams.first()
	}

	/// Get video resolution as (width, height)
	pub fn video_resolution(&self) -> Option<(u32, u32)> {
		self.primary_video().map(|v| (v.width, v.height))
	}
}

/// Video transcoding options
#[derive(Debug, Clone)]
pub struct VideoTranscodeOpts {
	/// Maximum dimension (video fits in max_dim x max_dim bounding box)
	pub max_dim: u32,
	/// Target bitrate in kbps
	pub bitrate: u32,
	/// Video codec (default: libx264)
	pub codec: String,
	/// Preset (ultrafast, fast, medium, slow, veryslow)
	pub preset: String,
}

impl Default for VideoTranscodeOpts {
	fn default() -> Self {
		Self {
			max_dim: 1080,
			bitrate: 5000,
			codec: "libx264".to_string(),
			preset: "medium".to_string(),
		}
	}
}

/// Audio extraction options
#[derive(Debug, Clone)]
pub struct AudioExtractOpts {
	/// Target bitrate in kbps
	pub bitrate: u32,
	/// Audio codec (default: libopus)
	pub codec: String,
}

impl Default for AudioExtractOpts {
	fn default() -> Self {
		Self { bitrate: 128, codec: "libopus".to_string() }
	}
}

/// FFmpeg command wrapper
pub struct FFmpeg;

impl FFmpeg {
	/// Probe a media file and get its information
	pub fn probe(input: &Path) -> ClResult<MediaInfo> {
		let mut args: Vec<&OsStr> =
			["-v", "quiet", "-print_format", "json", "-show_format", "-show_streams"]
				.into_iter()
				.chain(INPUT_WHITELIST)
				.map(OsStr::new)
				.collect();
		args.push(input.as_os_str());
		let output = run_tool("ffprobe", &args, &ToolLimits::PROBE)?;

		if !output.stdout_ok() {
			let stderr = String::from_utf8_lossy(&output.stderr);
			return Err(Error::Internal(format!("ffprobe failed: {}", stderr)));
		}

		let json: serde_json::Value = serde_json::from_slice(&output.stdout)
			.map_err(|e| Error::Internal(format!("failed to parse ffprobe output: {}", e)))?;

		Self::parse_probe_output(&json)
	}

	/// Parse ffprobe JSON output into MediaInfo
	fn parse_probe_output(json: &serde_json::Value) -> ClResult<MediaInfo> {
		let format = json
			.get("format")
			.ok_or(Error::Internal("missing format in ffprobe output".into()))?;

		let duration: f64 = format
			.get("duration")
			.and_then(|v| v.as_str())
			.and_then(|s| s.parse().ok())
			.unwrap_or(0.0);

		let format_name = format
			.get("format_name")
			.and_then(|v| v.as_str())
			.unwrap_or("unknown")
			.to_string();

		let streams = json.get("streams").and_then(|v| v.as_array()).map_or(&[][..], Vec::as_slice);

		let mut video_streams = Vec::new();
		let mut audio_streams = Vec::new();

		for stream in streams {
			let codec_type = stream.get("codec_type").and_then(|v| v.as_str());

			match codec_type {
				Some("video") => {
					if let Some(vs) = Self::parse_video_stream(stream) {
						video_streams.push(vs);
					}
				}
				Some("audio") => {
					if let Some(aus) = Self::parse_audio_stream(stream) {
						audio_streams.push(aus);
					}
				}
				_ => {}
			}
		}

		Ok(MediaInfo { duration, format: format_name, video_streams, audio_streams })
	}

	/// Parse a video stream from ffprobe output
	fn parse_video_stream(stream: &serde_json::Value) -> Option<VideoStream> {
		let index = u32::try_from(stream.get("index")?.as_u64()?).unwrap_or_default();
		let codec = stream.get("codec_name")?.as_str()?.to_string();
		let width = u32::try_from(stream.get("width")?.as_u64()?).unwrap_or_default();
		let height = u32::try_from(stream.get("height")?.as_u64()?).unwrap_or_default();

		// Parse frame rate from "30/1" or "30000/1001" format
		let frame_rate = stream
			.get("r_frame_rate")
			.and_then(|v| v.as_str())
			.and_then(|s| {
				let parts: Vec<&str> = s.split('/').collect();
				if parts.len() == 2 {
					let num: f64 = parts[0].parse().ok()?;
					let den: f64 = parts[1].parse().ok()?;
					Some(num / den)
				} else {
					s.parse().ok()
				}
			})
			.unwrap_or(30.0);

		let bitrate = stream
			.get("bit_rate")
			.and_then(|v| v.as_str())
			.and_then(|s| s.parse::<u64>().ok())
			.map(|b| u32::try_from(b / 1000).unwrap_or_default());

		Some(VideoStream { index, codec, width, height, frame_rate, bitrate })
	}

	/// Parse an audio stream from ffprobe output
	fn parse_audio_stream(stream: &serde_json::Value) -> Option<AudioStream> {
		let index = u32::try_from(stream.get("index")?.as_u64()?).unwrap_or_default();
		let codec = stream.get("codec_name")?.as_str()?.to_string();
		let channels = u32::try_from(stream.get("channels")?.as_u64()?).unwrap_or_default();
		let sample_rate = stream
			.get("sample_rate")
			.and_then(|v| v.as_str())
			.and_then(|s| s.parse().ok())
			.unwrap_or(48000);

		let bitrate = stream
			.get("bit_rate")
			.and_then(|v| v.as_str())
			.and_then(|s| s.parse::<u64>().ok())
			.map(|b| u32::try_from(b / 1000).unwrap_or_default());

		Some(AudioStream { index, codec, channels, sample_rate, bitrate })
	}

	/// Extract a frame from a video at a specific timestamp
	pub fn extract_frame(input: &Path, output: &Path, seek_seconds: f64) -> ClResult<()> {
		Self::run_ffmpeg(
			&["-y", "-ss", &format!("{:.3}", seek_seconds)],
			input,
			&["-vframes", "1", "-q:v", "2", "-update", "1"],
			output,
			&ToolLimits::FFMPEG_FRAME,
			"ffmpeg frame extraction failed",
		)
	}

	/// `ffmpeg <pre> <whitelists> -i <input> <post> <output>`; a non-zero exit is
	/// `Internal(failure)`.
	fn run_ffmpeg(
		pre: &[&str],
		input: &Path,
		post: &[&str],
		output: &Path,
		limits: &ToolLimits,
		failure: &str,
	) -> ClResult<()> {
		let mut args: Vec<&OsStr> = pre
			.iter()
			.copied()
			.chain(INPUT_WHITELIST)
			.chain(["-i"])
			.map(OsStr::new)
			.collect();
		args.push(input.as_os_str());
		args.extend(post.iter().map(OsStr::new));
		args.push(output.as_os_str());

		// Not `stdout_ok`: ffmpeg writes a file, and EOF on stdout says nothing of whether
		// that file is complete, so an overstay kill is a failure.
		if !run_tool("ffmpeg", &args, limits)?.status.success() {
			return Err(Error::Internal(failure.into()));
		}
		Ok(())
	}

	/// Transcode video to a specific quality
	pub fn transcode_video(
		input: &Path,
		output: &Path,
		opts: &VideoTranscodeOpts,
	) -> ClResult<(u32, u32)> {
		// Build the scale filter to fit in bounding box while maintaining aspect ratio
		// Crop to even dimensions (required by libx264) - removes at most 1 pixel
		let scale_filter = format!(
			"scale='min({},iw)':'min({},ih)':force_original_aspect_ratio=decrease,crop=trunc(iw/2)*2:trunc(ih/2)*2",
			opts.max_dim, opts.max_dim
		);

		Self::run_ffmpeg(
			&["-y"],
			input,
			&[
				"-c:v",
				&opts.codec,
				"-preset",
				&opts.preset,
				"-b:v",
				&format!("{}k", opts.bitrate),
				"-vf",
				&scale_filter,
				"-c:a",
				"aac",
				"-b:a",
				"128k",
				"-movflags",
				"+faststart",
			],
			output,
			&ToolLimits::FFMPEG_TRANSCODE,
			"ffmpeg video transcode failed",
		)?;

		// Get the actual output resolution
		let info = Self::probe(output)?;
		let resolution = info
			.video_resolution()
			.ok_or(Error::Internal("failed to get output video resolution".into()))?;

		Ok(resolution)
	}

	/// Extract audio from a video or transcode audio file
	pub fn extract_audio(input: &Path, output: &Path, opts: &AudioExtractOpts) -> ClResult<f64> {
		Self::run_ffmpeg(
			&["-y"],
			input,
			&[
				"-vn", // No video
				"-c:a",
				&opts.codec,
				"-b:a",
				&format!("{}k", opts.bitrate),
			],
			output,
			&ToolLimits::FFMPEG_TRANSCODE,
			"ffmpeg audio extraction failed",
		)?;

		// Get the duration of the output file
		let info = Self::probe(output)?;
		Ok(info.duration)
	}
}

// vim: ts=4
