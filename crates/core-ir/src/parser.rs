use crate::{IrError, Layout, Workflow, WorkflowDocument, validate_dag};

pub fn parse_workflow(input: &str) -> Result<Workflow, IrError> {
    let workflow: Workflow =
        toml::from_str(input).map_err(|error| IrError::WorkflowParse(error.to_string()))?;
    crate::validation::validate_workflow(&workflow)?;
    validate_dag(&workflow)?;
    Ok(workflow)
}

pub fn parse_layout(input: &str) -> Result<Layout, IrError> {
    let layout: Layout =
        serde_json::from_str(input).map_err(|error| IrError::LayoutParse(error.to_string()))?;
    crate::validation::validate_layout(&layout)?;
    Ok(layout)
}

pub fn parse_files(workflow_input: &str, layout_input: &str) -> Result<WorkflowDocument, IrError> {
    let workflow = parse_workflow(workflow_input)?;
    let layout = parse_layout(layout_input)?;
    if workflow.schema_version != 1 {
        return Err(IrError::UnsupportedSchema(workflow.schema_version));
    }
    if layout.schema_version != 1 {
        return Err(IrError::UnsupportedSchema(layout.schema_version));
    }
    if workflow.id != layout.workflow_id {
        return Err(IrError::LayoutNodeMismatch);
    }
    let workflow_ids: std::collections::BTreeSet<_> =
        workflow.nodes.iter().map(|node| node.id.as_str()).collect();
    let layout_ids: std::collections::BTreeSet<_> =
        layout.nodes.iter().map(|node| node.id.as_str()).collect();
    if workflow_ids != layout_ids {
        return Err(IrError::LayoutNodeMismatch);
    }
    let group_ids: std::collections::BTreeSet<_> = layout
        .groups
        .iter()
        .map(|group| group.id.as_str())
        .collect();
    if layout.groups.iter().any(|group| group.id.trim().is_empty()) {
        return Err(IrError::InvalidLayout(
            "layout group id must be non-empty".into(),
        ));
    }
    if group_ids.len() != layout.groups.len() {
        return Err(IrError::InvalidLayout("duplicate layout group id".into()));
    }
    if layout
        .groups
        .iter()
        .flat_map(|group| group.nodes.iter())
        .any(|id| !workflow_ids.contains(id.as_str()))
    {
        return Err(IrError::LayoutNodeMismatch);
    }
    validate_dag(&workflow)?;
    Ok(WorkflowDocument { workflow, layout })
}
