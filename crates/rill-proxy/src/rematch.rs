//! A rule action consumed by the tunnel before any egress is opened.
use async_trait::async_trait;
use rill_common::{
    adapter::Rematch, AdapterType, Metadata, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn,
    Result, RillError,
};
pub struct RematchAdapter {
    name: String,
    action: Rematch,
    health: ProxyHealth,
}
impl RematchAdapter {
    pub fn new(name: &str, action: Rematch) -> Self {
        Self {
            name: name.into(),
            action,
            health: ProxyHealth::new(),
        }
    }
}
#[async_trait]
impl ProxyAdapter for RematchAdapter {
    fn name(&self) -> &str {
        &self.name
    }
    fn addr(&self) -> &str {
        ""
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::Rematch
    }
    fn support_udp(&self) -> bool {
        true
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    fn rematch(&self) -> Option<&Rematch> {
        Some(&self.action)
    }
    async fn dial_tcp(&self, _: &Metadata) -> Result<Box<dyn ProxyConn>> {
        Err(RillError::Proxy("rematch requires rule dispatch".into()))
    }
    async fn dial_udp(&self, _: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        Err(RillError::Proxy("rematch requires rule dispatch".into()))
    }
}
