import pandas as pd
import os

dataset_dir = '数据集/CSE-CIC-IDS2018'
csv_files = [f for f in os.listdir(dataset_dir) if f.endswith('.csv')]

for file in csv_files:
    file_path = os.path.join(dataset_dir, file)
    try:
        df = pd.read_csv(file_path, nrows=100)
        if 'Label' in df.columns:
            unique_labels = df['Label'].unique()
            print(f'{file}: Label列唯一值 = {unique_labels}')
        else:
            print(f'{file}: 无Label列')
    except Exception as e:
        print(f'{file}: 读取错误 - {e}')
