
import pandas as pd

print("Reading dataset information...")

df = pd.read_csv("dataset/df.csv", nrows=5)

print("\nCOLUMN NAMES:")
print(df.columns.tolist())

print("\nDATA TYPES:")
print(df.dtypes)

print("\nFIRST 5 RECORDS:")
print(df.head().to_string())

print("\nDATASET CHECK COMPLETED!")
