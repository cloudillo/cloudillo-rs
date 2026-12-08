// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Hook implementation types and registry for hybrid DSL + native execution

use crate::prelude::*;
use cloudillo_core::app::AppState;
use cloudillo_core::notify::NewNotification;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;

use super::dsl::types::Operation;
use crate::dsl::DslEngine;
use crate::helpers;
use crate::post_store::Effects;
use crate::task::CreateAction;
use cloudillo_types::auth_adapter::ActionToken;

/// Result type for hook functions
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Native hook function type
/// Takes AppState and HookContext, returns a Future resolving to HookResult
pub type HookFunction = Arc<
	dyn Fn(Arc<AppState>, HookContext) -> BoxFuture<'static, ClResult<HookResult>> + Send + Sync,
>;

/// Represents how a hook is implemented
#[derive(Clone, Default)]
pub enum HookImplementation {
	/// DSL-based hook (declarative JSON operations)
	Dsl(Vec<Operation>),

	/// Native Rust async function implementation
	Native(HookFunction),

	/// Both DSL and native (DSL runs first, then native)
	Hybrid { dsl: Vec<Operation>, native: HookFunction },

	/// No hook defined
	#[default]
	None,
}

// Custom serialization for HookImplementation
// Only serializes DSL operations as Option<Vec<Operation>>, not native functions
impl Serialize for HookImplementation {
	fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
	where
		S: serde::Serializer,
	{
		match self {
			HookImplementation::Dsl(ops) => ops.serialize(serializer),
			HookImplementation::None => None::<Vec<Operation>>.serialize(serializer),
			HookImplementation::Native(_) => {
				// Can't serialize native functions, treat as None
				None::<Vec<Operation>>.serialize(serializer)
			}
			HookImplementation::Hybrid { dsl, .. } => {
				// Only serialize DSL portion, drop native
				dsl.serialize(serializer)
			}
		}
	}
}

// Custom deserialization for HookImplementation
impl<'de> Deserialize<'de> for HookImplementation {
	fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
	where
		D: serde::Deserializer<'de>,
	{
		let ops: Option<Vec<Operation>> = Option::deserialize(deserializer)?;
		match ops {
			None => Ok(HookImplementation::None),
			Some(ops) => Ok(HookImplementation::Dsl(ops)),
		}
	}
}

impl std::fmt::Debug for HookImplementation {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Dsl(ops) => f.debug_tuple("Dsl").field(ops).finish(),
			Self::Native(_) => f.debug_tuple("Native").field(&"<function>").finish(),
			Self::Hybrid { dsl, .. } => f
				.debug_struct("Hybrid")
				.field("dsl", dsl)
				.field("native", &"<function>")
				.finish(),
			Self::None => write!(f, "None"),
		}
	}
}

impl HookImplementation {
	/// Check if this hook is defined (not None)
	pub fn is_some(&self) -> bool {
		!matches!(self, HookImplementation::None)
	}

	/// Check if this hook is undefined
	pub fn is_none(&self) -> bool {
		matches!(self, HookImplementation::None)
	}
}

/// Result returned by hook execution
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookResult {
	/// Variables to merge back into context
	pub vars: HashMap<String, serde_json::Value>,

	/// Whether to continue processing (false = abort)
	///
	/// "Abort" skips the rest of `process_after_store` (WS forward, fan-out, delivery) but
	/// does **not** remove the stored row, which by then rests at 'A'. A hook that must
	/// *deny* rather than merely stop has to delete the row itself (`fshr::on_create`), or
	/// the check belongs pre-store (a `before_create`/`before_receive` hook).
	pub continue_processing: bool,

	/// Optional early return value
	pub return_value: Option<serde_json::Value>,

	/// Resting action status declared by the hook.
	///
	/// `None` means "no opinion" — the post-store pipeline defaults the
	/// action to `'A'` (active) so untouched actions go live and remain
	/// queryable by fan-out/broadcast/filter (`status=['A']`). A hook sets
	/// this to declare a different resting status (e.g. `'C'` confirmation,
	/// `'X'` rejected) which the pipeline writes once after processing.
	pub status: Option<char>,

	/// Inbox notification to create for the tenant. The inbound pipeline passes it to
	/// `cloudillo_core::notify::notify` after the resting-status write; ignored outbound.
	#[serde(skip)]
	pub notify: Option<NewNotification>,
}

impl Default for HookResult {
	fn default() -> Self {
		Self {
			vars: HashMap::new(),
			continue_processing: true,
			return_value: None,
			status: None,
			notify: None,
		}
	}
}

impl HookContext {
	/// An inbox notification about this action: `ref` = the action id, `actor` = its issuer
	/// (`render_push` titles read it), no role filter, no group key.
	pub fn notification(&self, kind: &str, data: serde_json::Value) -> NewNotification {
		NewNotification {
			kind: kind.into(),
			ref_: Some(self.action_id.as_str().into()),
			actor: Some(self.issuer.as_str().into()),
			for_role: None,
			data,
			group_key: None,
		}
	}
}

/// Hook type enumeration
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HookType {
	OnCreate,
	OnReceive,
	OnAccept,
	OnReject,
}

impl HookType {
	/// Get string representation of hook type
	pub fn as_str(&self) -> &'static str {
		match self {
			HookType::OnCreate => "on_create",
			HookType::OnReceive => "on_receive",
			HookType::OnAccept => "on_accept",
			HookType::OnReject => "on_reject",
		}
	}
}

/// Hook execution context
#[derive(Debug, Clone)]
pub struct HookContext {
	// Action data
	pub action_id: String,
	pub r#type: String,
	pub subtype: Option<String>,
	pub issuer: String,
	pub audience: Option<String>,
	pub parent: Option<String>,
	pub subject: Option<String>,
	pub content: Option<serde_json::Value>,
	pub attachments: Option<Vec<String>>,

	// Timestamps
	pub created_at: String,
	pub expires_at: Option<String>,

	// Context
	pub tn_id: TnId,
	pub tenant_tag: String,
	pub tenant_type: String,

	// Flags
	pub is_inbound: bool,
	pub is_outbound: bool,
	/// True when this action arrived pre-approved (a related token bundled under
	/// an owner-vouched APRV). A gating `on_receive` hook may read this to accept
	/// a relayed copy it would otherwise reject.
	pub pre_approved: bool,
	/// Which side-effect classes this run may trigger. A hook keeps its state writes, but
	/// emits actions, relays, stat updates or history syncs only when `propagate` is set.
	pub effects: Effects,

	// Client information
	/// Client IP address (available for inbound actions)
	pub client_address: Option<String>,

	// Variables set by operations
	pub vars: HashMap<String, serde_json::Value>,
}

impl HookContext {
	/// Create a new HookContext builder
	pub fn builder() -> HookContextBuilder {
		HookContextBuilder::default()
	}
}

/// Builder for HookContext with fluent API
pub struct HookContextBuilder {
	action_id: String,
	r#type: String,
	subtype: Option<String>,
	issuer: String,
	audience: Option<String>,
	parent: Option<String>,
	subject: Option<String>,
	content: Option<serde_json::Value>,
	attachments: Option<Vec<String>>,
	created_at: String,
	expires_at: Option<String>,
	tn_id: TnId,
	tenant_tag: String,
	tenant_type: String,
	is_inbound: bool,
	is_outbound: bool,
	pre_approved: bool,
	effects: Effects,
	client_address: Option<String>,
	vars: HashMap<String, serde_json::Value>,
}

impl Default for HookContextBuilder {
	fn default() -> Self {
		Self {
			action_id: String::new(),
			r#type: String::new(),
			subtype: None,
			issuer: String::new(),
			audience: None,
			parent: None,
			subject: None,
			content: None,
			attachments: None,
			created_at: String::new(),
			expires_at: None,
			tn_id: TnId(0),
			tenant_tag: String::new(),
			tenant_type: String::new(),
			is_inbound: false,
			is_outbound: false,
			pre_approved: false,
			effects: Effects::ALL,
			client_address: None,
			vars: HashMap::new(),
		}
	}
}

impl HookContextBuilder {
	/// Set action ID
	pub fn action_id(mut self, id: impl Into<String>) -> Self {
		self.action_id = id.into();
		self
	}

	/// Set action type
	pub fn action_type(mut self, t: impl Into<String>) -> Self {
		self.r#type = t.into();
		self
	}

	/// Set subtype
	pub fn subtype(mut self, st: Option<String>) -> Self {
		self.subtype = st;
		self
	}

	/// Set issuer
	pub fn issuer(mut self, i: impl Into<String>) -> Self {
		self.issuer = i.into();
		self
	}

	/// Set audience
	pub fn audience(mut self, a: Option<String>) -> Self {
		self.audience = a;
		self
	}

	/// Set parent action ID
	pub fn parent(mut self, p: Option<String>) -> Self {
		self.parent = p;
		self
	}

	/// Set subject
	pub fn subject(mut self, s: Option<String>) -> Self {
		self.subject = s;
		self
	}

	/// Set content
	pub fn content(mut self, c: Option<serde_json::Value>) -> Self {
		self.content = c;
		self
	}

	/// Set attachments
	pub fn attachments(mut self, a: Option<Vec<String>>) -> Self {
		self.attachments = a;
		self
	}

	/// Set created_at timestamp
	pub fn created_at(mut self, ts: impl Into<String>) -> Self {
		self.created_at = ts.into();
		self
	}

	/// Set expires_at timestamp
	pub fn expires_at(mut self, ts: Option<String>) -> Self {
		self.expires_at = ts;
		self
	}

	/// Set tenant info
	pub fn tenant(mut self, id: TnId, tag: impl Into<String>, typ: impl Into<String>) -> Self {
		self.tn_id = id;
		self.tenant_tag = tag.into();
		self.tenant_type = typ.into();
		self
	}

	/// Mark as inbound action
	pub fn inbound(mut self) -> Self {
		self.is_inbound = true;
		self.is_outbound = false;
		self
	}

	/// Mark as outbound action
	pub fn outbound(mut self) -> Self {
		self.is_inbound = false;
		self.is_outbound = true;
		self
	}

	/// Set client address
	pub fn client_address(mut self, addr: Option<String>) -> Self {
		self.client_address = addr;
		self
	}

	/// Mark this action as pre-approved (a related token under an owner-vouched APRV)
	pub fn pre_approved(mut self, pre_approved: bool) -> Self {
		self.pre_approved = pre_approved;
		self
	}

	/// Set the side-effect classes this run may trigger (default: all)
	pub fn effects(mut self, effects: Effects) -> Self {
		self.effects = effects;
		self
	}

	/// Set variables
	pub fn vars(mut self, vars: HashMap<String, serde_json::Value>) -> Self {
		self.vars = vars;
		self
	}

	/// Build the HookContext
	pub fn build(self) -> HookContext {
		HookContext {
			action_id: self.action_id,
			r#type: self.r#type,
			subtype: self.subtype,
			issuer: self.issuer,
			audience: self.audience,
			parent: self.parent,
			subject: self.subject,
			content: self.content,
			attachments: self.attachments,
			created_at: self.created_at,
			expires_at: self.expires_at,
			tn_id: self.tn_id,
			tenant_tag: self.tenant_tag,
			tenant_type: self.tenant_type,
			is_inbound: self.is_inbound,
			is_outbound: self.is_outbound,
			pre_approved: self.pre_approved,
			effects: self.effects,
			client_address: self.client_address,
			vars: self.vars,
		}
	}
}

/// Pre-store gate for a local `POST /api/actions`. Judges the acting user (on a community
/// tenant the actor differs from the issuer) and may rewrite the action. Err refuses it.
pub struct BeforeCreate {
	pub tn_id: TnId,
	/// The issuer (the tenant).
	pub tenant_tag: Box<str>,
	/// The posting user (`auth.id_tag`).
	pub actor: Box<str>,
	pub actor_roles: Box<[Box<str>]>,
	/// Base type and subtype, as `post_action` split them.
	pub typ: String,
	pub sub_typ: Option<String>,
	pub action: CreateAction,
}

pub type BeforeCreateFn =
	Arc<dyn Fn(App, BeforeCreate) -> BoxFuture<'static, ClResult<CreateAction>> + Send + Sync>;

/// Pre-store gate for an inbound token. Ephemeral types have no later stage, so this is also
/// their only hook.
pub struct BeforeReceive {
	pub tn_id: TnId,
	/// The raw JWT (the typing relay re-posts it).
	pub token: Box<str>,
	pub action: ActionToken,
	pub pre_approved: bool,
	/// Admitted as a hat relay.
	pub relayed: bool,
	/// `(type, issuer)` of the primary it was bundled with.
	pub primary: Option<(Box<str>, Box<str>)>,
	/// Side-effect classes allowed for this arrival (Backfill = state only).
	pub effects: Effects,
}

pub type BeforeReceiveFn =
	Arc<dyn Fn(App, BeforeReceive) -> BoxFuture<'static, ClResult<()>> + Send + Sync>;

/// All hooks for a specific action type
#[derive(Clone, Default)]
pub struct ActionTypeHooks {
	pub before_create: Option<BeforeCreateFn>,
	pub before_receive: Option<BeforeReceiveFn>,
	pub on_create: Option<HookFunction>,
	pub on_receive: Option<HookFunction>,
	pub on_accept: Option<HookFunction>,
	pub on_reject: Option<HookFunction>,
}

impl std::fmt::Debug for ActionTypeHooks {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("ActionTypeHooks")
			.field("before_create", &self.before_create.as_ref().map(|_| ".."))
			.field("before_receive", &self.before_receive.as_ref().map(|_| ".."))
			.field("on_create", &self.on_create.as_ref().map(|_| ".."))
			.field("on_receive", &self.on_receive.as_ref().map(|_| ".."))
			.field("on_accept", &self.on_accept.as_ref().map(|_| ".."))
			.field("on_reject", &self.on_reject.as_ref().map(|_| ".."))
			.finish()
	}
}

/// Registry of native hook implementations
#[derive(Debug)]
pub struct HookRegistry {
	hooks: HashMap<String, ActionTypeHooks>,
}

impl HookRegistry {
	/// Create a new empty hook registry
	pub fn new() -> Self {
		Self { hooks: HashMap::new() }
	}

	/// Register a complete action type with all hooks
	pub fn register_type(&mut self, type_name: &str, hooks: ActionTypeHooks) {
		self.hooks.insert(type_name.to_string(), hooks);
	}

	/// Register a single hook for an action type
	pub fn register_hook(&mut self, type_name: &str, hook_type: HookType, function: HookFunction) {
		let entry = self.hooks.entry(type_name.to_string()).or_default();

		match hook_type {
			HookType::OnCreate => entry.on_create = Some(function),
			HookType::OnReceive => entry.on_receive = Some(function),
			HookType::OnAccept => entry.on_accept = Some(function),
			HookType::OnReject => entry.on_reject = Some(function),
		}
	}

	/// Get hook function if registered
	pub fn get_hook(&self, type_name: &str, hook_type: HookType) -> Option<&HookFunction> {
		self.hooks.get(type_name).and_then(|hooks| match hook_type {
			HookType::OnCreate => hooks.on_create.as_ref(),
			HookType::OnReceive => hooks.on_receive.as_ref(),
			HookType::OnAccept => hooks.on_accept.as_ref(),
			HookType::OnReject => hooks.on_reject.as_ref(),
		})
	}

	/// Check if a hook is registered
	pub fn has_hook(&self, type_name: &str, hook_type: HookType) -> bool {
		self.get_hook(type_name, hook_type).is_some()
	}

	/// Get all registered action types
	pub fn registered_types(&self) -> Vec<&str> {
		self.hooks.keys().map(String::as_str).collect()
	}
}

/// The registry key `post_store::execute_hook` dispatches on, and the hooks under it.
async fn registered(app: &App, typ: &str, sub: Option<&str>) -> ClResult<Option<ActionTypeHooks>> {
	let Some(key) = app.ext::<Arc<DslEngine>>()?.resolve_action_type(typ, sub) else {
		return Ok(None);
	};
	let registry = app.ext::<Arc<tokio::sync::RwLock<HookRegistry>>>()?;
	Ok(registry.read().await.hooks.get(&key).cloned())
}

/// Run the type's `before_create` hook; no hook passes the action through.
pub async fn run_before_create(app: &App, ctx: BeforeCreate) -> ClResult<CreateAction> {
	match registered(app, &ctx.typ, ctx.sub_typ.as_deref())
		.await?
		.and_then(|h| h.before_create)
	{
		Some(hook) => hook(app.clone(), ctx).await,
		None => Ok(ctx.action),
	}
}

/// Run the type's `before_receive` hook; no hook passes the token through.
pub async fn run_before_receive(app: &App, ctx: BeforeReceive) -> ClResult<()> {
	let (typ, sub) = helpers::extract_type_and_subtype(&ctx.action.t);
	match registered(app, &typ, sub.as_deref()).await?.and_then(|h| h.before_receive) {
		Some(hook) => hook(app.clone(), ctx).await,
		None => Ok(()),
	}
}

impl Default for HookRegistry {
	fn default() -> Self {
		Self::new()
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn test_hook_type_str_conversion() {
		assert_eq!(HookType::OnCreate.as_str(), "on_create");
		assert_eq!(HookType::OnReceive.as_str(), "on_receive");
		assert_eq!(HookType::OnAccept.as_str(), "on_accept");
		assert_eq!(HookType::OnReject.as_str(), "on_reject");
	}

	#[test]
	fn test_hook_result_default() {
		let result = HookResult::default();
		assert!(result.vars.is_empty());
		assert!(result.continue_processing);
		assert!(result.return_value.is_none());
		assert!(result.status.is_none());
		assert!(result.notify.is_none());
	}

	#[test]
	fn test_hook_registry_create() {
		let registry = HookRegistry::new();
		assert!(registry.registered_types().is_empty());
	}

	#[test]
	fn test_hook_registry_register_hook() {
		let mut registry = HookRegistry::new();

		// Create a dummy hook function
		let hook: HookFunction = Arc::new(|_, _| Box::pin(async { Ok(HookResult::default()) }));

		registry.register_hook("TEST", HookType::OnCreate, hook.clone());
		assert!(registry.has_hook("TEST", HookType::OnCreate));
		assert!(!registry.has_hook("TEST", HookType::OnReceive));
	}

	#[test]
	fn test_hook_implementation_default() {
		let impl_hook = HookImplementation::default();
		assert!(matches!(impl_hook, HookImplementation::None));
	}

	#[test]
	fn test_hook_context_creation() {
		let context = HookContext {
			action_id: "a1~test".to_string(),
			r#type: "POST".to_string(),
			subtype: None,
			issuer: "user1".to_string(),
			audience: None,
			parent: None,
			subject: None,
			content: None,
			attachments: None,
			created_at: "2025-11-09T00:00:00Z".to_string(),
			expires_at: None,
			tn_id: TnId(1),
			tenant_tag: "dev".to_string(),
			tenant_type: "user".to_string(),
			is_inbound: false,
			is_outbound: true,
			pre_approved: false,
			effects: Effects::ALL,
			client_address: None,
			vars: HashMap::new(),
		};

		assert_eq!(context.action_id, "a1~test");
		assert_eq!(context.r#type, "POST");
		assert_eq!(context.issuer, "user1");
	}
}

// vim: ts=4
