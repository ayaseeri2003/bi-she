import pandas as pd
import os

dataset_dir = '数据集/CSE-CIC-IDS2018'
csv_files = [f for f in os.listdir(dataset_dir) if f.endswith('.csv')]

for file in csv_files:
    file_path = os.path.join(dataset_dir, file)
    try:
        df = pd.read_csv(file_path)
        if 'Label' in df.columns:
            label_counts = df['Label'].value_counts()
            print(f'\n{file}:')
            print(f'  数据形状: {df.shape}')
            print(f'  Label分布:')
            for label, count in label_counts.items():
                print(f'    {label}: {count} ({count/len(df)*100:.2f}%)')
        else:
            print(f'{file}: 无Label列')
    except Exception as e:
        print(f'{file}: 读取错误 - {e}')
