#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
自动训练脚本 - 遍历所有CSE-CIC-IDS2018数据集文件并生成模型
"""

import os
import sys
import pandas as pd

# 添加src目录到Python路径
sys.path.append(os.path.join(os.path.dirname(__file__), 'src'))

from data_preprocessing.data_processor import DataProcessor
from anomaly_detection.anomaly_detector import AnomalyDetector

def train_on_dataset(file_path, model_type='二分类模型', batch_size=100000):
    """在单个数据集上训练模型"""
    print(f"\n=== 开始处理文件: {os.path.basename(file_path)} ===")
    
    # 检查文件大小
    file_size = os.path.getsize(file_path) / (1024 * 1024)  # MB
    print(f"文件大小: {file_size:.2f} MB")
    
    # 初始化数据处理器
    data_processor = DataProcessor()
    
    # 分批读取数据
    print("正在加载数据...")
    chunks = []
    try:
        for i, chunk in enumerate(pd.read_csv(file_path, chunksize=batch_size)):
            print(f"加载第 {i+1} 批数据，形状: {chunk.shape}")
            chunks.append(chunk)
            
            # 限制处理的批次数量，避免内存不足
            if len(chunks) * batch_size > 1000000:  # 最多处理100万条数据
                print("数据量过大，只处理前100万条数据")
                break
        
        if not chunks:
            print("错误：数据加载失败")
            return False
        
        data = pd.concat(chunks, ignore_index=True)
        print(f"加载完成，总数据形状: {data.shape}")
    except Exception as e:
        print(f"加载数据失败: {e}")
        return False
    
    # 检查Label列是否存在
    if 'Label' not in data.columns:
        print("错误：数据集中没有Label列")
        return False
    
    # 清洗数据
    print("正在清洗数据...")
    try:
        cleaned_data = data_processor.clean_data(data)
        print(f"清洗完成，剩余样本: {cleaned_data.shape[0]}")
    except Exception as e:
        print(f"数据清洗失败: {e}")
        return False
    
    # 检查清洗后的数据量
    if len(cleaned_data) < 10:
        print("错误：清洗后样本数量过少，无法训练")
        return False
    
    # 选择特征列
    feature_cols = [col for col in cleaned_data.columns if col != 'Label']
    
    # 归一化数据
    print("正在归一化数据...")
    try:
        normalized_data = data_processor.normalize_data(cleaned_data, feature_cols)
    except Exception as e:
        print(f"数据归一化失败: {e}")
        return False
    
    # 分割数据
    print("正在分割数据...")
    try:
        X_train, X_test, y_train, y_test = data_processor.split_data(normalized_data, 'Label')
        print(f"分割完成，训练集: {X_train.shape}, 测试集: {X_test.shape}")
    except Exception as e:
        print(f"数据分割失败: {e}")
        return False
    
    # 初始化异常检测器
    anomaly_detector = AnomalyDetector()
    
    # 训练模型
    print(f"正在训练{model_type}...")
    try:
        if model_type == '二分类模型':
            model = anomaly_detector.train_binary_classifier(X_train, y_train)
        elif model_type == '多分类模型':
            model = anomaly_detector.train_multi_classifier(X_train, y_train)
        elif model_type == '集成模型':
            model = anomaly_detector.train_ensemble_model(X_train, y_train)
        else:
            print("错误：无效的模型类型")
            return False
    except Exception as e:
        print(f"模型训练失败: {e}")
        return False
    
    # 评估模型
    print("正在评估模型...")
    try:
        metrics = anomaly_detector.evaluate_model(model, X_test, y_test)
        print("模型评估结果:")
        for metric, value in metrics.items():
            print(f"  {metric}: {value:.4f}")
    except Exception as e:
        print(f"模型评估失败: {e}")
    
    # 保存模型
    file_name = os.path.basename(file_path).replace('.csv', '')
    model_name = f"{model_type.replace(' ', '_').lower()}_{file_name}"
    anomaly_detector.save_model(model, model_name)
    print(f"模型已保存到: models/{model_name}.pkl")
    
    # 释放内存
    del data, cleaned_data, normalized_data, X_train, X_test, y_train, y_test, model
    import gc
    gc.collect()
    
    return True

def main():
    """主函数"""
    # 数据集目录
    dataset_dir = 'd:\\2025-python\\异常流量检测\\数据集\\CSE-CIC-IDS2018'
    
    # 确保models目录存在
    os.makedirs('models', exist_ok=True)
    
    # 列出所有CSV文件
    csv_files = [f for f in os.listdir(dataset_dir) if f.endswith('.csv')]
    
    if not csv_files:
        print("错误：数据集目录中没有找到CSV文件")
        return
    
    print(f"发现 {len(csv_files)} 个数据集文件:")
    for file in csv_files:
        print(f"  - {file}")
    
    # 遍历所有文件进行训练
    success_count = 0
    total_count = len(csv_files)
    
    for file_name in csv_files:
        file_path = os.path.join(dataset_dir, file_name)
        success = train_on_dataset(file_path, model_type='二分类模型')
        if success:
            success_count += 1
    
    print(f"\n=== 训练完成 ===")
    print(f"成功训练: {success_count}/{total_count}")
    print(f"生成的模型文件已保存到 models/ 目录")

if __name__ == '__main__':
    main()
