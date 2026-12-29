use crate::adapter::{intern_adapter, Adapter};
use rill_common::{Metadata, Rule, RuleMatchHelper, RuleType};
use smol_str::SmolStr;

pub struct RematchName {
    names: SmolStr,
    adapter: Adapter,
}
impl RematchName {
    pub fn new(names: &str, adapter: &str) -> Result<Self, String> {
        if names.split('/').any(|n| n.trim().is_empty()) {
            return Err("empty rematch name".into());
        }
        Ok(Self {
            names: names.into(),
            adapter: intern_adapter(adapter),
        })
    }
}
impl Rule for RematchName {
    fn rule_type(&self) -> RuleType {
        RuleType::RematchName
    }
    fn payload(&self) -> &str {
        &self.names
    }
    fn adapter(&self) -> &str {
        &self.adapter
    }
    fn match_metadata(&self, _: &Metadata, helper: &RuleMatchHelper) -> bool {
        !helper.rematch_name.is_empty()
            && self
                .names
                .split('/')
                .any(|n| n.trim() == helper.rematch_name)
    }
}
