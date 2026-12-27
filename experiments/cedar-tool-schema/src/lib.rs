use std::error::Error;

use cedar_policy_mcp_schema_generator::{SchemaGenerator, SchemaGeneratorConfig};
use mcp_tools_sdk::description::ServerDescription;
use serde_json::Value;

pub const TOOLS: &str = include_str!("../fixtures/tools.json");

pub fn generate(tools: &str) -> Result<Value, Box<dyn Error>> {
    let config = SchemaGeneratorConfig::default().objects_as_records(true);
    let mut generator = SchemaGenerator::from_cedarschema_str_with_config(
        include_str!("../fixtures/stub.cedarschema"),
        config,
    )?;
    generator.add_actions_from_server_description(&ServerDescription::from_json_str(tools)?)?;
    let mut schema = serde_json::to_value(generator.get_schema())?;
    schema.sort_all_objects();
    Ok(schema)
}
