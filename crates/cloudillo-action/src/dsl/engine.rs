// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! DSL Engine for executing action type hooks
//!
//! The engine loads action definitions, validates them, and executes lifecycle hooks
//! (on_create, on_receive, on_accept, on_reject) with proper resource limits and error handling.

use super::operations::{EARLY_RETURN_MARKER, OperationExecutor};
use super::types::{
	ActionDefinition, BehaviorFlags, ContentSchema, ContentType, FieldConstraint, FieldConstraints,
	FieldType, SchemaField,
};
use super::validator;
use crate::hooks::{HookContext, HookResult, HookType};
use crate::prelude::*;
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::timeout;

/// Maximum hook execution time
const HOOK_TIMEOUT: Duration = Duration::from_secs(5);

/// Cap on a serialized object body when its schema names none. `properties` bounds only the
/// names a schema lists, so without a default an undeclared key rides the 1 MiB request limit
/// into a signed, fanned-out token — and `STAT`/`PRES` declare `properties: None`, accepting
/// any object at all. Every bundled object schema's declared maxima sum well under this
/// (largest is `APKG` at ~6 KB); `POST:LDOC` raises it explicitly.
const DEFAULT_OBJECT_MAX_BYTES: usize = 16 * 1024;

/// Most names a token's `crit` claim may carry; a longer list is refused outright.
const MAX_CRIT_ENTRIES: usize = 16;

/// Flag chars this node understands in a token's `f` claim — `$f:<char>` in `crit`.
/// R/r reactions, C/c comments, O/o open/closed (`helpers::is_capability_enabled`, `is_open`);
/// the REST form is `cloudillo_types::api_enums::ActionFlags`.
pub const KNOWN_FLAG_CHARS: &[char] = &['R', 'r', 'C', 'c', 'O', 'o'];

/// `ActionToken` serde wire names — `$<claim>` in `crit`. `_` is the PoW nonce.
/// Keep in sync with `cloudillo_types::auth_adapter::ActionToken`.
const ACTION_TOKEN_CLAIMS: &[&str] = &[
	"iss", "k", "t", "c", "p", "a", "aud", "sub", "iat", "exp", "f", "v", "h", "ch", "_", "crit",
];

/// Every `"TYPE:SUB"` a native hook branches on, or registers a hook for. Checked at boot
/// (`cloudillo::app`) against `DslEngine::is_known`: a hook-handled subtype missing from its
/// base's `subtypes` map (and without its own definition) would be refused on arrival.
/// Not derivable from hook code — add the entry when a hook learns a new subtype.
pub const HOOK_HANDLED_TYPES: &[&str] = &[
	"CONN:ACC",
	"CONN:DEL",
	"CONN:UPD",
	"FLLW:DEL",
	"CMNT:DEL",
	"CMNT:UPD",
	"MSG:DEL",
	"MSG:UPD",
	"PRES:TYPING",
	"FSHR:ADMIN",
	"FSHR:WRITE",
	"FSHR:COMMENT",
	"FSHR:DEL",
	"SUBS:UPD",
	"SUBS:DEL",
	"SUBS:ROLE",
	"INVT:DEL",
	"REACT:DEL",
	"PIN:DEL",
	"PTNR:DEL",
	"IDP:REG",
	"CONV:UPD",
	"BDG:STD",
	"BDG:PAT",
];

/// DSL Engine - loads and executes action type definitions
#[derive(Debug, Default)]
pub struct DslEngine {
	definitions: HashMap<String, ActionDefinition>,
}

impl DslEngine {
	/// Create a new DSL engine
	pub fn new() -> Self {
		Self::default()
	}

	/// Load action definition from JSON file
	pub fn load_definition_from_file(&mut self, path: impl AsRef<Path>) -> ClResult<()> {
		let content = std::fs::read_to_string(path)?;
		let definition: ActionDefinition = serde_json::from_str(&content).map_err(|e| {
			tracing::error!("Failed to parse DSL definition: {}", e);
			Error::Parse
		})?;

		// Validate definition
		if let Err(errors) = validator::validate_definition(&definition) {
			let error_msg = errors
				.iter()
				.map(|e| format!("{}: {}", e.path, e.message))
				.collect::<Vec<_>>()
				.join(", ");
			tracing::error!("Invalid DSL definition: {}", error_msg);
			return Err(Error::ValidationError(format!(
				"Invalid action definition: {}",
				error_msg
			)));
		}

		let action_type = definition.r#type.clone();
		self.definitions.insert(action_type.clone(), definition);

		tracing::info!("Loaded DSL definition: {}", action_type);
		Ok(())
	}

	/// Load action definition from JSON string
	pub fn load_definition_from_json(&mut self, json: &str) -> ClResult<()> {
		let definition: ActionDefinition = serde_json::from_str(json).map_err(|e| {
			tracing::error!("Failed to parse DSL definition: {}", e);
			Error::Parse
		})?;

		// Validate definition
		if let Err(errors) = validator::validate_definition(&definition) {
			let error_msg = errors
				.iter()
				.map(|e| format!("{}: {}", e.path, e.message))
				.collect::<Vec<_>>()
				.join(", ");
			tracing::error!("Invalid DSL definition: {}", error_msg);
			return Err(Error::ValidationError(format!(
				"Invalid action definition: {}",
				error_msg
			)));
		}

		let action_type = definition.r#type.clone();
		self.definitions.insert(action_type.clone(), definition);

		tracing::info!("Loaded DSL definition: {}", action_type);
		Ok(())
	}

	/// Load action definition directly
	pub fn load_definition(&mut self, definition: ActionDefinition) {
		let action_type = definition.r#type.clone();
		self.definitions.insert(action_type.clone(), definition);
		tracing::info!("Loaded DSL definition: {}", action_type);
	}

	/// Load all definitions from a directory
	pub fn load_definitions_from_dir(&mut self, dir: impl AsRef<Path>) -> ClResult<usize> {
		let dir = dir.as_ref();
		let mut count = 0;

		for entry in std::fs::read_dir(dir)? {
			let entry = entry?;
			let path = entry.path();

			if path.extension().and_then(|s| s.to_str()) == Some("json") {
				match self.load_definition_from_file(&path) {
					Ok(()) => count += 1,
					Err(e) => {
						tracing::error!("Failed to load definition from {:?}: {}", path, e);
					}
				}
			}
		}

		tracing::info!("Loaded {} DSL definitions from {:?}", count, dir);
		Ok(count)
	}

	/// The definition governing an action, resolved the way `resolve_action_type` does:
	/// the combined `"TYPE:SUBTYPE"` key first, then the base type before the colon.
	/// Accepts the subType either as `sub_typ` or already embedded in `typ`, because both
	/// forms reach the store (`helpers::extract_type_and_subtype` exists for that reason).
	pub fn definition_for(&self, typ: &str, sub_typ: Option<&str>) -> Option<&ActionDefinition> {
		if let Some(key) = self.resolve_action_type(typ, sub_typ)
			&& let Some(def) = self.definitions.get(&key)
		{
			return Some(def);
		}
		// `resolve_action_type` does not split an *embedded* subtype, so `"POST:LDOC"` with
		// no definition of its own still has to fall back to `"POST"`.
		typ.split(':').next().and_then(|base| self.definitions.get(base))
	}

	/// Every loaded definition, for startup validation of fields `load_definition` skips.
	pub fn definitions(&self) -> impl Iterator<Item = (&str, &ActionDefinition)> {
		self.definitions.iter().map(|(k, v)| (k.as_str(), v))
	}

	/// Strict known-check on a token-form type (`ActionToken.t`: `"TYPE"` or `"TYPE:SUB"`).
	/// Known iff the exact key has its own definition, or SUB is listed in BASE's `subtypes`
	/// map. Unlike `definition_for`, an unlisted subtype never falls back to its base.
	pub fn is_known(&self, t: &str) -> bool {
		if self.definitions.contains_key(t) {
			return true;
		}
		let Some((base, sub)) = t.split_once(':') else { return false };
		self.definitions
			.get(base)
			.and_then(|d| d.subtypes.as_ref())
			.is_some_and(|m| m.contains_key(sub))
	}

	/// Check a token's `crit` claim against `def`, the definition resolved for the token.
	/// Name forms: a top-level content field (`def`'s schema properties), `$<claim>` (an
	/// `ActionToken` wire name) and `$f:<char>` (`KNOWN_FLAG_CHARS`). Err carries the first
	/// unknown name, or a too-many-entries message past `MAX_CRIT_ENTRIES`.
	pub fn check_crit(
		&self,
		def: &ActionDefinition,
		crit: Option<&[Box<str>]>,
	) -> Result<(), String> {
		let Some(crit) = crit else { return Ok(()) };
		if crit.len() > MAX_CRIT_ENTRIES {
			return Err(format!("crit has {} entries (max {MAX_CRIT_ENTRIES})", crit.len()));
		}
		let props = def
			.schema
			.as_ref()
			.and_then(|s| s.content.as_ref())
			.and_then(|c| c.properties.as_ref());
		for name in crit {
			let known = if let Some(flag) = name.strip_prefix("$f:") {
				let mut chars = flag.chars();
				matches!(
					(chars.next(), chars.next()),
					(Some(c), None) if KNOWN_FLAG_CHARS.contains(&c)
				)
			} else if let Some(claim) = name.strip_prefix('$') {
				ACTION_TOKEN_CLAIMS.contains(&claim)
			} else {
				props.is_some_and(|p| p.contains_key(name.as_ref()))
			};
			if !known {
				return Err(name.to_string());
			}
		}
		Ok(())
	}

	/// Resolve action type for hook lookup.
	/// Tries full type (typ:sub_typ) first, then falls back to base type.
	pub fn resolve_action_type(&self, typ: &str, sub_typ: Option<&str>) -> Option<String> {
		if let Some(st) = sub_typ {
			let full = format!("{}:{}", typ, st);
			if self.definitions.contains_key(&full) {
				return Some(full);
			}
		}
		if self.definitions.contains_key(typ) { Some(typ.to_string()) } else { None }
	}

	/// Whether `action_type` has a `hook_type` hook: DSL operations in its definition, or a
	/// native hook in the `HookRegistry` (where [`Self::execute_hook`] falls through to).
	pub async fn has_hook(
		&self,
		app: &App,
		action_type: &str,
		hook_type: HookType,
	) -> ClResult<bool> {
		use crate::hooks::HookImplementation;
		let Some(definition) = self.definitions.get(action_type) else { return Ok(false) };
		let implementation = match hook_type {
			HookType::OnCreate => &definition.hooks.on_create,
			HookType::OnReceive => &definition.hooks.on_receive,
			HookType::OnAccept => &definition.hooks.on_accept,
			HookType::OnReject => &definition.hooks.on_reject,
		};
		if let HookImplementation::Dsl(ops) = implementation
			&& !ops.is_empty()
		{
			return Ok(true);
		}
		let hook_reg = app.ext::<Arc<tokio::sync::RwLock<crate::hooks::HookRegistry>>>()?;
		Ok(hook_reg.read().await.has_hook(action_type, hook_type))
	}

	/// Execute a hook for an action type
	///
	/// Returns `true` if processing should continue, `false` if the hook
	/// requested to abort further processing (e.g. spurious CONN:ACC).
	pub async fn execute_hook(
		&self,
		app: &App,
		action_type: &str,
		hook_type: HookType,
		mut context: HookContext,
	) -> ClResult<bool> {
		use crate::hooks::HookImplementation;

		let definition = self.definitions.get(action_type).ok_or_else(|| {
			Error::ValidationError(format!("Action definition not found: {}", action_type))
		})?;

		let implementation = match hook_type {
			HookType::OnCreate => &definition.hooks.on_create,
			HookType::OnReceive => &definition.hooks.on_receive,
			HookType::OnAccept => &definition.hooks.on_accept,
			HookType::OnReject => &definition.hooks.on_reject,
		};

		// Execute hook based on implementation type
		match implementation {
			HookImplementation::None => {
				// Check if there's a native hook registered for this action type
				let hook_reg = app.ext::<Arc<tokio::sync::RwLock<crate::hooks::HookRegistry>>>()?;
				let registry = hook_reg.read().await;
				if let Some(hook_fn) = registry.get_hook(action_type, hook_type) {
					let hook_fn = hook_fn.clone();
					drop(registry);
					match timeout(HOOK_TIMEOUT, hook_fn(app.clone(), context)).await {
						Ok(Ok(hook_result)) => {
							if !hook_result.continue_processing {
								tracing::debug!("Native hook requested to abort processing");
							}
							Ok(hook_result.continue_processing)
						}
						Ok(Err(e)) => Err(e),
						Err(_) => Err(Error::Timeout),
					}
				} else {
					drop(registry);
					Ok(true)
				}
			}

			HookImplementation::Dsl(operations) => {
				if operations.is_empty() {
					return Ok(true);
				}

				// Execute DSL operations with timeout
				let execution = async {
					let mut executor = OperationExecutor::new(app);

					for operation in operations {
						match executor.execute(operation, &mut context).await {
							Ok(()) => {}
							Err(Error::ValidationError(ref msg)) if msg == EARLY_RETURN_MARKER => {
								tracing::debug!("DSL hook early return");
								break;
							}
							Err(e) => return Err(e),
						}
					}

					Ok(true)
				};

				match timeout(HOOK_TIMEOUT, execution).await {
					Ok(result) => result,
					Err(_) => Err(Error::Timeout),
				}
			}

			HookImplementation::Native(_) => {
				// Look up and execute native hook from registry
				let hook_reg = app.ext::<Arc<tokio::sync::RwLock<crate::hooks::HookRegistry>>>()?;
				let registry = hook_reg.read().await;
				if let Some(hook_fn) = registry.get_hook(action_type, hook_type) {
					let hook_fn = hook_fn.clone();
					drop(registry);
					match timeout(HOOK_TIMEOUT, hook_fn(app.clone(), context)).await {
						Ok(Ok(hook_result)) => {
							if !hook_result.continue_processing {
								tracing::debug!("Native hook requested to abort processing");
							}
							Ok(hook_result.continue_processing)
						}
						Ok(Err(e)) => Err(e),
						Err(_) => Err(Error::Timeout),
					}
				} else {
					drop(registry);
					tracing::warn!(
						"Native hook not found in registry for {} hook on action type: {}",
						hook_type.as_str(),
						action_type
					);
					Ok(true)
				}
			}

			HookImplementation::Hybrid { dsl, .. } => {
				// Execute DSL operations first
				if !dsl.is_empty() {
					let execution = async {
						let mut executor = OperationExecutor::new(app);

						for operation in dsl {
							match executor.execute(operation, &mut context).await {
								Ok(()) => {}
								Err(Error::ValidationError(ref msg))
									if msg == EARLY_RETURN_MARKER =>
								{
									tracing::debug!("DSL hook early return");
									break;
								}
								Err(e) => return Err(e),
							}
						}

						Ok(())
					};

					match timeout(HOOK_TIMEOUT, execution).await {
						Ok(result) => result?,
						Err(_) => return Err(Error::Timeout),
					}
				}

				// Then execute native function
				let hook_reg = app.ext::<Arc<tokio::sync::RwLock<crate::hooks::HookRegistry>>>()?;
				let registry = hook_reg.read().await;
				if let Some(hook_fn) = registry.get_hook(action_type, hook_type) {
					let hook_fn = hook_fn.clone();
					drop(registry);
					match timeout(HOOK_TIMEOUT, hook_fn(app.clone(), context)).await {
						Ok(Ok(hook_result)) => {
							if !hook_result.continue_processing {
								tracing::debug!("Hybrid native hook requested to abort processing");
							}
							Ok(hook_result.continue_processing)
						}
						Ok(Err(e)) => Err(e),
						Err(_) => Err(Error::Timeout),
					}
				} else {
					drop(registry);
					Ok(true)
				}
			}
		}
	}

	/// Execute a hook for an action type and return the HookResult
	/// This is useful for synchronous endpoints that need to return the hook's response
	pub async fn execute_hook_with_result(
		&self,
		app: &App,
		action_type: &str,
		hook_type: HookType,
		mut context: HookContext,
	) -> ClResult<HookResult> {
		use crate::hooks::HookImplementation;

		let definition = self.definitions.get(action_type).ok_or_else(|| {
			Error::ValidationError(format!("Action definition not found: {}", action_type))
		})?;

		let implementation = match hook_type {
			HookType::OnCreate => &definition.hooks.on_create,
			HookType::OnReceive => &definition.hooks.on_receive,
			HookType::OnAccept => &definition.hooks.on_accept,
			HookType::OnReject => &definition.hooks.on_reject,
		};

		// Execute hook based on implementation type
		match implementation {
			HookImplementation::None => {
				// Check if there's a native hook registered for this action type
				let hook_reg = app.ext::<Arc<tokio::sync::RwLock<crate::hooks::HookRegistry>>>()?;
				let registry = hook_reg.read().await;
				if let Some(hook_fn) = registry.get_hook(action_type, hook_type) {
					let hook_fn = hook_fn.clone();
					drop(registry);
					match timeout(HOOK_TIMEOUT, hook_fn(app.clone(), context)).await {
						Ok(Ok(hook_result)) => Ok(hook_result),
						Ok(Err(e)) => Err(e),
						Err(_) => Err(Error::Timeout),
					}
				} else {
					drop(registry);
					Ok(HookResult::default())
				}
			}

			HookImplementation::Dsl(operations) => {
				if operations.is_empty() {
					return Ok(HookResult::default());
				}

				// Execute DSL operations with timeout
				let execution = async {
					let mut executor = OperationExecutor::new(app);

					for operation in operations {
						match executor.execute(operation, &mut context).await {
							Ok(()) => {}
							Err(Error::ValidationError(ref msg)) if msg == EARLY_RETURN_MARKER => {
								tracing::debug!("DSL hook early return");
								break;
							}
							Err(e) => return Err(e),
						}
					}

					Ok(HookResult {
						vars: context.vars.clone(),
						continue_processing: true,
						return_value: None,
						status: None,
						notify: None,
					})
				};

				match timeout(HOOK_TIMEOUT, execution).await {
					Ok(result) => result,
					Err(_) => Err(Error::Timeout),
				}
			}

			HookImplementation::Native(_) => {
				// Look up and execute native hook from registry
				let hook_reg = app.ext::<Arc<tokio::sync::RwLock<crate::hooks::HookRegistry>>>()?;
				let registry = hook_reg.read().await;
				if let Some(hook_fn) = registry.get_hook(action_type, hook_type) {
					let hook_fn = hook_fn.clone();
					drop(registry);
					match timeout(HOOK_TIMEOUT, hook_fn(app.clone(), context)).await {
						Ok(Ok(hook_result)) => Ok(hook_result),
						Ok(Err(e)) => Err(e),
						Err(_) => Err(Error::Timeout),
					}
				} else {
					drop(registry);
					tracing::warn!(
						"Native hook not found in registry for {} hook on action type: {}",
						hook_type.as_str(),
						action_type
					);
					Ok(HookResult::default())
				}
			}

			HookImplementation::Hybrid { dsl, .. } => {
				// Execute DSL operations first
				if !dsl.is_empty() {
					let execution = async {
						let mut executor = OperationExecutor::new(app);

						for operation in dsl {
							match executor.execute(operation, &mut context).await {
								Ok(()) => {}
								Err(Error::ValidationError(ref msg))
									if msg == EARLY_RETURN_MARKER =>
								{
									tracing::debug!("DSL hook early return");
									break;
								}
								Err(e) => return Err(e),
							}
						}

						Ok(())
					};

					match timeout(HOOK_TIMEOUT, execution).await {
						Ok(result) => result?,
						Err(_) => return Err(Error::Timeout),
					}
				}

				// Then execute native function
				let hook_reg = app.ext::<Arc<tokio::sync::RwLock<crate::hooks::HookRegistry>>>()?;
				let registry = hook_reg.read().await;
				if let Some(hook_fn) = registry.get_hook(action_type, hook_type) {
					let hook_fn = hook_fn.clone();
					drop(registry);
					match timeout(HOOK_TIMEOUT, hook_fn(app.clone(), context)).await {
						Ok(Ok(hook_result)) => Ok(hook_result),
						Ok(Err(e)) => Err(e),
						Err(_) => Err(Error::Timeout),
					}
				} else {
					drop(registry);
					Ok(HookResult::default())
				}
			}
		}
	}

	/// Get behavior flags for an already-resolved definition key.
	///
	/// `action_type` is a single string — either a combined `"TYPE:SUBTYPE"` key or a bare
	/// base type. It carries no separate `sub_typ`, so a caller holding a `(typ, sub_typ)`
	/// pair must call [`Self::definition_for`] directly or it will silently get the base
	/// type's behavior.
	pub fn get_behavior(&self, action_type: &str) -> Option<&BehaviorFlags> {
		self.definition_for(action_type, None).map(|d| &d.behavior)
	}

	/// Get field constraints for an already-resolved definition key.
	///
	/// Base- or combined-key only; see [`Self::get_behavior`] for the `sub_typ` caveat.
	pub fn get_field_constraints(&self, action_type: &str) -> Option<&FieldConstraints> {
		self.definition_for(action_type, None).map(|d| &d.fields)
	}

	/// Get key pattern for an already-resolved definition key.
	///
	/// Base- or combined-key only; see [`Self::get_behavior`] for the `sub_typ` caveat.
	pub fn get_key_pattern(&self, action_type: &str) -> Option<&str> {
		self.definition_for(action_type, None).and_then(|d| d.key_pattern.as_deref())
	}

	/// Resolve the content shorthand: when the schema for `action_type` (resolved like
	/// [`Self::validate_content`]) sets `wrap_scalar` and `c` is a non-null non-object,
	/// the content means `{ <wrap_scalar>: c }`. Anything else is returned as is.
	pub fn normalize_content<'a>(
		&self,
		action_type: &str,
		c: Option<&'a serde_json::Value>,
	) -> Option<Cow<'a, serde_json::Value>> {
		let c = c?;
		let wrap = self
			.definition_for(action_type, None)
			.and_then(|d| d.schema.as_ref())
			.and_then(|w| w.content.as_ref())
			.and_then(|s| s.wrap_scalar.as_deref());
		Some(wrap_scalar(wrap, c))
	}

	/// Validate action content against the schema defined for an action type.
	///
	/// Returns Ok(()) if content is valid or no schema is defined.
	/// Returns Err with validation details if content violates the schema.
	pub fn validate_content(
		&self,
		action_type: &str,
		content: Option<&serde_json::Value>,
	) -> ClResult<()> {
		let definition = self.definition_for(action_type, None).ok_or_else(|| {
			Error::ValidationError(format!("Unknown action type: {}", action_type))
		})?;

		// Check field constraints for content
		if let Some(FieldConstraint::Required) = definition.fields.content
			&& (content.is_none() || matches!(content, Some(serde_json::Value::Null)))
		{
			return Err(Error::ValidationError(format!(
				"Content is required for action type {}",
				action_type
			)));
		}

		if let Some(FieldConstraint::Forbidden) = definition.fields.content
			&& content.is_some()
			&& !matches!(content, Some(serde_json::Value::Null))
		{
			return Err(Error::ValidationError(format!(
				"Content is forbidden for action type {}",
				action_type
			)));
		}

		// If no schema defined or no content, validation passes
		let Some(schema_wrapper) = &definition.schema else {
			return Ok(());
		};
		let Some(schema) = &schema_wrapper.content else {
			return Ok(());
		};
		let Some(content) = content else {
			return Ok(());
		};

		let content = wrap_scalar(schema.wrap_scalar.as_deref(), content);
		self.validate_value_against_schema(&content, schema, "content")
	}

	/// Validate an action instance's field presence against the type's declared
	/// `FieldConstraints` (Required / Forbidden / optional), like `validate_content`
	/// but for every constrained field. Each bool means "field present (non-null)".
	/// Resolves the definition with the same full-type-then-base-type fallback as
	/// `validate_content` (e.g. "REACT:LIKE" → "REACT").
	#[allow(clippy::fn_params_excessive_bools)]
	pub fn validate_field_constraints(
		&self,
		action_type: &str,
		has_content: bool,
		has_audience: bool,
		has_subject: bool,
		has_parent: bool,
		has_attachments: bool,
	) -> ClResult<()> {
		let definition = self.definition_for(action_type, None).ok_or_else(|| {
			Error::ValidationError(format!("Unknown action type: {}", action_type))
		})?;

		let fields = &definition.fields;
		for (name, constraint, present) in [
			("content", fields.content, has_content),
			("audience", fields.audience, has_audience),
			("subject", fields.subject, has_subject),
			("parent", fields.parent, has_parent),
			("attachments", fields.attachments, has_attachments),
		] {
			match constraint {
				Some(FieldConstraint::Required) if !present => {
					return Err(Error::ValidationError(format!(
						"Field '{}' is required for action type {}",
						name, action_type
					)));
				}
				Some(FieldConstraint::Forbidden) if present => {
					return Err(Error::ValidationError(format!(
						"Field '{}' is forbidden for action type {}",
						name, action_type
					)));
				}
				_ => {}
			}
		}

		Ok(())
	}

	/// Validate a value against a content schema
	fn validate_value_against_schema(
		&self,
		value: &serde_json::Value,
		schema: &ContentSchema,
		path: &str,
	) -> ClResult<()> {
		match schema.content_type {
			ContentType::String => {
				let s = value
					.as_str()
					.ok_or_else(|| Error::ValidationError(format!("{}: expected string", path)))?;

				// Check min_length
				if let Some(min) = schema.min_length
					&& s.len() < min
				{
					return Err(Error::ValidationError(format!(
						"{}: string too short (min {})",
						path, min
					)));
				}

				// Check max_length
				if let Some(max) = schema.max_length
					&& s.len() > max
				{
					return Err(Error::ValidationError(format!(
						"{}: string too long (max {})",
						path, max
					)));
				}

				// Check pattern
				if let Some(ref pattern) = schema.pattern {
					let re = regex::Regex::new(pattern).map_err(|e| {
						Error::ValidationError(format!("{}: invalid pattern: {}", path, e))
					})?;
					if !re.is_match(s) {
						return Err(Error::ValidationError(format!(
							"{}: string does not match pattern",
							path
						)));
					}
				}

				// Check enum
				if let Some(ref allowed) = schema.r#enum {
					let string_val = serde_json::Value::String(s.to_string());
					if !allowed.contains(&string_val) {
						return Err(Error::ValidationError(format!(
							"{}: value not in allowed enum",
							path
						)));
					}
				}
			}

			ContentType::Number => {
				if !value.is_number() {
					return Err(Error::ValidationError(format!("{}: expected number", path)));
				}

				// Check enum
				if let Some(ref allowed) = schema.r#enum
					&& !allowed.contains(value)
				{
					return Err(Error::ValidationError(format!(
						"{}: value not in allowed enum",
						path
					)));
				}
			}

			ContentType::Boolean => {
				if !value.is_boolean() {
					return Err(Error::ValidationError(format!("{}: expected boolean", path)));
				}
			}

			ContentType::Object => {
				let obj = value
					.as_object()
					.ok_or_else(|| Error::ValidationError(format!("{}: expected object", path)))?;

				// `properties` bounds only the names a schema lists; unknown keys pass
				// untouched, so `max_length` (serialized JSON bytes, same unit as the
				// string caps) is the only bound below the 1 MiB request limit. An absent
				// `max_length` is the default cap, not "unbounded" — see
				// `DEFAULT_OBJECT_MAX_BYTES`.
				let max = schema.max_length.unwrap_or(DEFAULT_OBJECT_MAX_BYTES);
				// Fail closed: a body that will not serialize is treated as oversized.
				let len = serde_json::to_string(value).map_or(usize::MAX, |s| s.len());
				if len > max {
					return Err(Error::ValidationError(format!(
						"{path}: object too large ({len} bytes, max {max})"
					)));
				}

				// Check required properties
				if let Some(ref required) = schema.required {
					for prop in required {
						if !obj.contains_key(prop) {
							return Err(Error::ValidationError(format!(
								"{}: missing required property '{}'",
								path, prop
							)));
						}
					}
				}

				// Validate individual properties
				if let Some(ref properties) = schema.properties {
					for (prop_name, prop_schema) in properties {
						if let Some(prop_value) = obj.get(prop_name) {
							self.validate_field_value(
								prop_value,
								prop_schema,
								&format!("{}.{}", path, prop_name),
							)?;
						}
					}
				}
			}

			ContentType::Json => {
				// Json type accepts any valid JSON - no further validation
			}
		}

		Ok(())
	}

	/// Validate a field value against a schema field definition
	#[expect(clippy::self_only_used_in_recursion)]
	fn validate_field_value(
		&self,
		value: &serde_json::Value,
		schema: &SchemaField,
		path: &str,
	) -> ClResult<()> {
		match schema.field_type {
			FieldType::String => {
				let s = value
					.as_str()
					.ok_or_else(|| Error::ValidationError(format!("{}: expected string", path)))?;

				if let Some(min) = schema.min_length
					&& s.len() < min
				{
					return Err(Error::ValidationError(format!(
						"{}: string too short (min {})",
						path, min
					)));
				}

				if let Some(max) = schema.max_length
					&& s.len() > max
				{
					return Err(Error::ValidationError(format!(
						"{}: string too long (max {})",
						path, max
					)));
				}

				if let Some(ref allowed) = schema.r#enum {
					let string_val = serde_json::Value::String(s.to_string());
					if !allowed.contains(&string_val) {
						return Err(Error::ValidationError(format!(
							"{}: value '{}' not in allowed enum",
							path, s
						)));
					}
				}
			}

			FieldType::Number => {
				if !value.is_number() {
					return Err(Error::ValidationError(format!("{}: expected number", path)));
				}
			}

			FieldType::Boolean => {
				if !value.is_boolean() {
					return Err(Error::ValidationError(format!("{}: expected boolean", path)));
				}
			}

			FieldType::Array => {
				let arr = value
					.as_array()
					.ok_or_else(|| Error::ValidationError(format!("{}: expected array", path)))?;

				if let Some(ref item_schema) = schema.items {
					for (i, item) in arr.iter().enumerate() {
						self.validate_field_value(item, item_schema, &format!("{}[{}]", path, i))?;
					}
				}
			}

			FieldType::Json => {
				// Json type accepts any valid JSON
			}
		}

		Ok(())
	}

	/// List all loaded action types
	pub fn list_action_types(&self) -> Vec<String> {
		self.definitions.keys().cloned().collect()
	}

	/// Get statistics about loaded definitions
	pub fn stats(&self) -> DslEngineStats {
		let total_definitions = self.definitions.len();
		let mut hook_counts = HookCounts::default();

		for def in self.definitions.values() {
			if def.hooks.on_create.is_some() {
				hook_counts.on_create += 1;
			}
			if def.hooks.on_receive.is_some() {
				hook_counts.on_receive += 1;
			}
			if def.hooks.on_accept.is_some() {
				hook_counts.on_accept += 1;
			}
			if def.hooks.on_reject.is_some() {
				hook_counts.on_reject += 1;
			}
		}

		DslEngineStats { total_definitions, hook_counts }
	}
}

/// Wrap a non-null, non-object `c` as `{ key: c }` when the schema names a `wrap_scalar` key.
fn wrap_scalar<'a>(key: Option<&str>, c: &'a serde_json::Value) -> Cow<'a, serde_json::Value> {
	match key {
		Some(key) if !c.is_null() && !c.is_object() => {
			let mut obj = serde_json::Map::new();
			obj.insert(key.to_string(), c.clone());
			Cow::Owned(serde_json::Value::Object(obj))
		}
		_ => Cow::Borrowed(c),
	}
}

/// DSL engine statistics
#[derive(Debug, Clone)]
pub struct DslEngineStats {
	pub total_definitions: usize,
	pub hook_counts: HookCounts,
}

/// Hook counts
#[derive(Debug, Clone, Default)]
pub struct HookCounts {
	pub on_create: usize,
	pub on_receive: usize,
	pub on_accept: usize,
	pub on_reject: usize,
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn test_load_definition_from_json() {
		let _ = r#"
		{
			"type": "TEST",
			"version": "1.0",
			"description": "Test action",
			"fields": {},
			"behavior": {},
			"hooks": {}
		}
		"#;

		// Note: Can't create App in test without full initialization
		// This test would need mock/test fixtures
	}

	#[test]
	fn test_validate_field_constraints() {
		let mut engine = DslEngine::new();
		// content Required, audience Forbidden, subject Required; parent/attachments optional.
		engine
			.load_definition_from_json(
				r#"
				{
					"type": "TFLD",
					"version": "1.0",
					"description": "Field-constraint test action",
					"fields": {
						"content": "required",
						"audience": "forbidden",
						"subject": "required"
					},
					"behavior": {},
					"hooks": {}
				}
				"#,
			)
			.expect("definition should load");

		// Satisfied: content + subject present, audience absent → ok.
		assert!(
			engine
				.validate_field_constraints("TFLD", true, false, true, false, false)
				.is_ok()
		);

		// Required-missing: content absent → error.
		assert!(
			engine
				.validate_field_constraints("TFLD", false, false, true, false, false)
				.is_err()
		);

		// Required-missing: subject absent → error.
		assert!(
			engine
				.validate_field_constraints("TFLD", true, false, false, false, false)
				.is_err()
		);

		// Forbidden-present: audience present → error.
		assert!(
			engine
				.validate_field_constraints("TFLD", true, true, true, false, false)
				.is_err()
		);

		// Base-type fallback: subtype resolves to base "TFLD".
		assert!(
			engine
				.validate_field_constraints("TFLD:X", true, false, true, false, false)
				.is_ok()
		);

		// Unknown type → error.
		assert!(
			engine
				.validate_field_constraints("NOPE", true, false, true, false, false)
				.is_err()
		);
	}

	/// An object schema that names no `max_length` is capped at
	/// `DEFAULT_OBJECT_MAX_BYTES`, not left unbounded. `STAT` and `PRES` are the shape this
	/// closes — `properties: None`, so every key is undeclared and nothing else bounds them.
	#[test]
	fn an_object_schema_without_max_length_is_capped_by_default() {
		let mut engine = DslEngine::new();
		engine
			.load_definition_from_json(
				r#"
				{
					"type": "TOBJ",
					"version": "1.0",
					"description": "Unbounded-object test action",
					"fields": { "content": "required" },
					"schema": { "content": { "type": "object" } },
					"behavior": {},
					"hooks": {}
				}
				"#,
			)
			.expect("load definition");

		let small = serde_json::json!({ "anything": "small" });
		engine
			.validate_content("TOBJ", Some(&small))
			.expect("a small object still passes");

		let big = serde_json::json!({ "anything": "x".repeat(20_000) });
		assert!(
			engine.validate_content("TOBJ", Some(&big)).is_err(),
			"~20 KB must be refused by the default cap"
		);
	}

	fn builtin_engine() -> DslEngine {
		let mut engine = DslEngine::new();
		for def in crate::dsl::definitions::get_definitions() {
			engine.load_definition(def);
		}
		engine
	}

	#[test]
	fn is_known_is_strict_about_subtypes() {
		let engine = builtin_engine();
		for t in [
			"POST",
			"POST:TEXT",
			"POST:VIDEO",
			"POST:DOC",
			"MSG:TEXT",
			"MSG:IMG",
			"MSG:FILE",
			"CMNT:UPD",
			"SUBS:ROLE",
			"IDP:REG",
			"BDG:STD",
			"FSHR",
		] {
			assert!(engine.is_known(t), "{t} must be known");
		}
		for t in ["REACT:NEW", "CONN:XYZ", "FSHR:XYZ", "IDP:XYZ", "IDP", "XYZ", "POST:", ""] {
			assert!(!engine.is_known(t), "{t} must be unknown");
		}
	}

	#[test]
	fn every_hook_handled_type_is_known() {
		let engine = builtin_engine();
		for t in HOOK_HANDLED_TYPES {
			assert!(engine.is_known(t), "hook-handled {t} is not known");
		}
	}

	#[test]
	fn check_crit_refuses_unknown_names() {
		let engine = builtin_engine();
		let def = engine.definition_for("CONN", None).expect("CONN is built in");
		let crit = |names: &[&str]| -> Vec<Box<str>> { names.iter().map(|&n| n.into()).collect() };

		assert_eq!(engine.check_crit(def, None), Ok(()));
		assert_eq!(engine.check_crit(def, Some(&*crit(&["msg", "$iat", "$_", "$f:O"]))), Ok(()));
		assert_eq!(engine.check_crit(def, Some(&*crit(&["msg", "nope"]))), Err("nope".into()));
		assert_eq!(engine.check_crit(def, Some(&*crit(&["$zz"]))), Err("$zz".into()));
		assert_eq!(engine.check_crit(def, Some(&*crit(&["$f:Z"]))), Err("$f:Z".into()));
		assert_eq!(engine.check_crit(def, Some(&*crit(&["$f:Oo"]))), Err("$f:Oo".into()));
		assert!(engine.check_crit(def, Some(&*crit(&["$iat"; 17]))).is_err());
	}

	#[test]
	fn conn_content_accepts_the_scalar_shorthand_and_the_object_form() {
		let engine = builtin_engine();
		let bare = serde_json::json!("hello");
		assert_eq!(
			engine.normalize_content("CONN", Some(&bare)).map(Cow::into_owned),
			Some(serde_json::json!({ "msg": "hello" }))
		);
		engine.validate_content("CONN", Some(&bare)).expect("bare string is `{msg}`");
		let obj = serde_json::json!({ "msg": "hello", "roles": "member:member" });
		engine.validate_content("CONN", Some(&obj)).expect("object form");
		// The raw inbound type resolves to the base CONN schema
		engine
			.validate_content("CONN:UPD", Some(&obj))
			.expect("CONN:UPD resolves to CONN");
		assert_eq!(
			engine.normalize_content("CONN:UPD", Some(&bare)).map(Cow::into_owned),
			Some(serde_json::json!({ "msg": "hello" }))
		);

		let long = "x".repeat(501);
		assert!(engine.validate_content("CONN", Some(&serde_json::json!(long))).is_err());
		assert!(
			engine
				.validate_content("CONN", Some(&serde_json::json!({ "msg": long })))
				.is_err()
		);
	}

	#[test]
	fn aprv_content_is_an_optional_object_without_shorthand() {
		let engine = builtin_engine();
		engine.validate_content("APRV", None).expect("content stays optional");
		engine
			.validate_content("APRV", Some(&serde_json::json!({ "r": "contributor" })))
			.expect("hat endorsement content");
		let bare = serde_json::json!("contributor");
		assert!(engine.validate_content("APRV", Some(&bare)).is_err());
		assert_eq!(engine.normalize_content("APRV", Some(&bare)).map(Cow::into_owned), Some(bare));
	}

	/// The REST `flags` object (`api_enums::ActionFlags`) spells out every letter this node
	/// understands, both cases, and nothing else.
	#[test]
	fn action_flags_cover_known_flag_chars() {
		use cloudillo_types::api_enums::ActionFlags;
		let on = ActionFlags { reactions: true, comments: true, open: true }.to_letters();
		let off = ActionFlags { reactions: false, comments: false, open: false }.to_letters();
		let mut letters: Vec<char> = on.chars().chain(off.chars()).collect();
		let mut known = KNOWN_FLAG_CHARS.to_vec();
		letters.sort_unstable();
		known.sort_unstable();
		assert_eq!(letters, known);
	}
}
