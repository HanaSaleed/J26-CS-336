# Component 2 notebooks

This structure follows the staged notebook workflow used by `network_flow_v2`, adapted to the two datasets in the Physical Sensor and Application-Layer component.

- `notebooks/ton_iot/`: physical sensor behaviour pipeline.
- `notebooks/edge_iiotset/`: application-layer detection pipeline.

Each dataset has six stages:
1. Dataset analysis
2. Feature selection
3. Data preparation
4. Model training
5. Model evaluation
6. Ensemble development

These are clean scaffolds, not copied model results. Existing Python experiments and reports in the repository remain the source of previously completed work until their contents are reproduced and validated in notebooks.

Keep the two dataset pipelines independent. Do not copy network-flow model results into this component.
