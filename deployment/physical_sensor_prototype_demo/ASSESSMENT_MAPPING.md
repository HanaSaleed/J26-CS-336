# Progress Presentation 1: prototype evidence map

The assessment sheet evaluates the complete project presentation, not just this software demo. Use the prototype as evidence for the implementation-related criteria and pair it with research, planning, presentation, and user-validation evidence.

| Mark-sheet area | Evidence available in this prototype | What is still needed for a strong claim |
|---|---|---|
| Proven gap / problem definition (LO1, 10%) | The app explains why a cyber alert alone does not establish physical process impact and why a sensor deviation can be benign. The scenario selector shows aligned, cyber-only, sensor-only, and stable cases. | Support the problem with literature and your actual research scope. Demonstrate on authentic, time-aligned records; synthetic scenarios are only a logic demonstration. |
| Proof of concept (LO1) | Local CSV input, sensor deviation detection, configurable time matching, persistence, timeline, and evidence explanation provide an end-to-end rule-based demonstration. | Generate or select a defensible application-layer signal and pair it with physical data from the same system/time period. Show a reproducible run and known limitations. |
| Specialized knowledge (LO2, 25%) | The app applies robust median/MAD deviation scoring, time alignment, persistence, and analyst review. It does not consume `label` or `type` fields. | Explain why these methods fit the problem, how parameters are chosen, and how the module differs from generic network-flow classification. Compare against appropriate baselines. |
| Technology in the key area (LO2) | An offline HTML/CSS/JavaScript interface validates CSV headers and UTC ISO 8601 timestamps, plots telemetry, and reports rule evidence without a server. | Explain relevant edge technologies and profile the actual method on the intended gateway hardware. The current interface is not an edge deployment or a trained application detector. |
| Design excellence (LO3, 40%) | Separate signal timelines, editable thresholds, clear alert rationale, local processing, and synthetic edge cases make the demo inspectable. | Bring a working demo, show error handling and a useful analyst workflow, and collect feedback on clarity/usability. |
| Completion of prototype/research | The browser demo and synthetic inputs are implemented. Its status panel separates implemented work from planned integration. | Use your project plan and dated evidence to report overall completion and delays. This demo alone cannot establish the rubric's approximately 50% project-completion benchmark. |
| Standards and best practices (LO3) | UTC timestamps are required; schemas and numeric ranges are checked; repeated timestamp rows are retained and counted; labels are excluded; no automatic response is performed. | Add data provenance, versioned parameter configuration, reproducible result records, secure handling for real data, and specific standards required by the supervisor or deployment context. Do not claim formal standards compliance from these conventions alone. |
| User / functional requirements (LO3) | FR-01 to FR-05 describe loading, validation, detecting, matching, and explaining evidence. | Confirm the requirements with a supervisor and intended analyst/user; add acceptance criteria and report whether each is met. |
| Risk mitigation (LO3) | The app describes risks from clock mismatch, false positives, baseline contamination/drift, data exposure, and unsafe response, with controls. | Add a dated project risk register with owner, likelihood/impact, contingency, and current status. Validate the controls on real data and target hardware. |
| Communication (LO4, 15%) | The guided walkthrough gives a presentation sequence and points to explain in Q&A. | Rehearse, manage timing, use the visuals, and prepare to defend data alignment, thresholds, false alarms, and limitations. Software cannot demonstrate stage presence or Q&A performance. |
| Commercialization (LO5, 10%) | The prototype states a user-benefit hypothesis: time-linked evidence may help analysts prioritize review. | Gather user evidence, identify deployment constraints and likely beneficiaries, and support any business or commercialization claim. The hypothesis is not market validation. |

## Recommended evidence to gather before the presentation

1. A source and schema description for both the sensor data and application-layer activity signal.
2. A documented time-alignment rule and a check that both streams refer to the same device/campaign and time basis.
3. A reproducible comparison of sensor-only, application-only, and combined methods, using a validation split that does not leak time or labels.
4. Detection and false-alarm measures, plus runtime, memory, and latency measurements on the intended edge hardware.
5. Supervisor/intended-user feedback, project-plan status, and a current risk register.
6. A short rehearsed demonstration using synthetic cases first, followed by authentic data only if its alignment is defensible.

Do not interpret the current `HIGH`, `REVIEW`, or `LOW` statuses as calibrated probabilities or proof of causation. The TON_IoT attack campaigns are time-separated in the inspected telemetry; verify a defensible join before presenting sensor/application fusion results.
