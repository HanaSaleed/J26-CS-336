# IIoT sensor + application evidence prototype

This offline browser demo illustrates the proposed component: compare physical-sensor changes with nearby application activity, check persistence, and show the evidence behind a review cue.

## Run it

1. Open `index.html` in Edge or another modern browser.
2. Start with the built-in synthetic scenario. Try each option in **Sample scenario**.
3. To try CSV input, choose both files from `examples/` and click **Analyze files**.

No install is required. The page does not send uploaded records to a server.

## CSV format

Sensor readings need `timestamp,sensor_value`. Application records need `timestamp,activity_score`. Use ISO 8601 UTC timestamps ending in `Z` in both files. Invalid timestamps, missing values, and invalid numeric values are reported instead of being silently skipped. Repeated timestamps are counted and retained; the demo does not deduplicate records. `activity_score` must be a numeric value from 0 to 1; for this demonstration, values at or above 0.5 count as elevated. This score is an input to the prototype, not a trained or validated application-layer detector.

The demo uses the first 20 sensor rows (or all rows when fewer than 20 are provided) as a baseline. It then applies a robust deviation threshold, time-matches elevated application records, and requires a configurable number of consecutive unusual sensor samples. `HIGH`, `REVIEW`, and `LOW` are rule outcomes, not probability estimates or validated risk levels. The app warns when elevated app events do not overlap the sensor period within the selected window.

## Assessment guide

See `ASSESSMENT_MAPPING.md` for a criterion-by-criterion map to the PP1 mark sheet and the additional research evidence still needed. The presentation criteria for communication, project-plan completion, and commercialization cannot be satisfied by the software alone.

## Research limits

- Built-in scenarios and example CSVs are synthetic.
- The prototype does not show that cyber activity caused a physical change.
- Dataset timestamps and attack campaigns may not support defensible sensor/application fusion. Use only genuinely aligned data and document the alignment rule.
- The work so far includes TON_IoT physical-telemetry audits and exploratory baselines. Application-layer correlation, user feedback, and a deployed edge prototype are still planned.
- This is a research demonstration, not a production security or safety control.
