// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Settings subsystem types and service

pub mod handler;
pub mod service;
pub mod types;

pub use types::{
	DefinitionMatch, FrozenSettingsRegistry, PermissionLevel, Setting, SettingDefinition,
	SettingDefinitionBuilder, SettingScope, SettingValue, SettingsRegistry,
};

/// Tenant setting: incoming connection requests are handled M=manual, A=auto-accept, I=ignore.
pub const CONNECTION_MODE_SETTING: &str = "profile.connection_mode";
/// Tenant setting: whether others may follow the tenant.
pub const ALLOW_FOLLOWERS_SETTING: &str = "profile.allow_followers";
/// Tenant setting: relation the profile offers first, `connect` or `follow`; unset = connect.
pub const DEFAULT_RELATION_SETTING: &str = "profile.default_relation";

// vim: ts=4
