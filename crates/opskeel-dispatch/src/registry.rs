//! 能力注册中心 [`CapabilityRegistry`] 与预编译 JSON Schema 校验器。
//!
//! 每项能力注册时即编译其 `CapabilitySpec::params_schema` 为 [`jsonschema::Validator`]，
//! 调用第 1 步（查注册中心）与第 2 步（Schema 校验）均零网络/零磁盘 I/O。

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use jsonschema::Validator;
use opskeel_core::{Capability, CapabilitySpec, Value};
use opskeel_redact::Redactor;

use crate::error::DispatchError;

/// 注册表中的单条能力记录（能力实现 + 预编译的 JSON Schema 校验器）。
#[derive(Clone)]
pub(crate) struct RegisteredCapability {
    pub(crate) capability: Arc<dyn Capability>,
    pub(crate) validator: Arc<Validator>,
}

impl RegisteredCapability {
    /// 校验调用参数是否符合能力声明的 JSON Schema；返回脱敏后的错误摘要。
    pub(crate) fn validate_params(
        &self,
        params: &Value,
        redactor: &Redactor,
    ) -> Result<(), String> {
        let mut messages = Vec::new();
        for err in self.validator.iter_errors(params) {
            let path = err.instance_path().to_string();
            let raw = if path.is_empty() {
                err.to_string()
            } else {
                format!("{path}: {err}")
            };
            messages.push(redactor.redact_payload(&raw));
            if messages.len() >= 8 {
                break;
            }
        }
        if messages.is_empty() {
            Ok(())
        } else {
            Err(messages.join("; "))
        }
    }
}

/// 线程安全的能力注册中心。
#[derive(Default)]
pub(crate) struct CapabilityRegistry {
    entries: RwLock<BTreeMap<String, RegisteredCapability>>,
}

impl std::fmt::Debug for CapabilityRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.read_lock().len();
        f.debug_struct("CapabilityRegistry")
            .field("count", &count)
            .finish()
    }
}

impl CapabilityRegistry {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// 注册一项能力：编译其 `params_schema` 并拒绝重复 ID。
    pub(crate) fn register(&self, capability: Arc<dyn Capability>) -> Result<(), DispatchError> {
        let spec = capability.spec();
        let id = spec.id.as_str().to_owned();
        let schema_value = serde_json::to_value(&spec.params_schema).map_err(|e| {
            DispatchError::Registry(format!("能力 `{id}` 的 params_schema 无法序列化：{e}"))
        })?;
        let validator = jsonschema::validator_for(&schema_value).map_err(|e| {
            DispatchError::Registry(format!("能力 `{id}` 的 JSON Schema 编译失败：{e}"))
        })?;

        let mut guard = self.write_lock();
        if guard.contains_key(&id) {
            return Err(DispatchError::Registry(format!("能力 `{id}` 已重复注册")));
        }
        guard.insert(
            id,
            RegisteredCapability {
                capability,
                validator: Arc::new(validator),
            },
        );
        Ok(())
    }

    pub(crate) fn get(&self, capability_id: &str) -> Option<RegisteredCapability> {
        self.read_lock().get(capability_id).cloned()
    }

    pub(crate) fn list_specs(&self) -> Vec<CapabilitySpec> {
        self.read_lock()
            .values()
            .map(|e| e.capability.spec().clone())
            .collect()
    }

    fn read_lock(&self) -> std::sync::RwLockReadGuard<'_, BTreeMap<String, RegisteredCapability>> {
        self.entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write_lock(
        &self,
    ) -> std::sync::RwLockWriteGuard<'_, BTreeMap<String, RegisteredCapability>> {
        self.entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}
