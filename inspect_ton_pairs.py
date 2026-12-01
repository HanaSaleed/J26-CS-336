from pathlib import Path
import pandas as pd

processed = Path(
    r"C:\Users\ASUS\Downloads\Processed_IoT_dataset_TON-IIOT\Processed_IoT_dataset"
)

ground_truth = Path(
    r"C:\Users\ASUS\Downloads\TON_IoT_GroundTruth"
)

for sensor_file in sorted(processed.glob("*.csv")):
    gt_file = ground_truth / f"GroundTruth_{sensor_file.name}"

    print("\n" + "=" * 80)
    print(f"SENSOR DATA: {sensor_file.name}")
    print("=" * 80)

    if not gt_file.exists():
        print(f"GROUND TRUTH NOT FOUND: {gt_file.name}")
        continue

    sensor = pd.read_csv(sensor_file, nrows=3)
    labels = pd.read_csv(gt_file, nrows=3)

    print("\nSensor columns:")
    print(sensor.columns.tolist())
    print("\nSensor sample:")
    print(sensor.to_string(index=False))

    print("\nGround-truth columns:")
    print(labels.columns.tolist())
    print("\nGround-truth sample:")
    print(labels.to_string(index=False))
