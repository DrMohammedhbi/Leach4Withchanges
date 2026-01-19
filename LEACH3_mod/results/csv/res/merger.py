import pandas as pd
import glob
import sys

path = sys.argv[1]+'/'+'*.csv'
csv_files = glob.glob(path) 

dataframes = []

for i, file in enumerate(csv_files, start=1):
    df = pd.read_csv(file)
    df["Node"] = df["Node"].apply(lambda x: f"{x}_{i}")
    dataframes.append(df)

# Merge all the dataframes into one
merged_df = pd.concat(dataframes, ignore_index=True)

merged_df.to_csv(sys.argv[1]+'.csv', index=False)

