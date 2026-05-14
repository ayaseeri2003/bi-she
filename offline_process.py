#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
离线数据处理脚本 - 预处理所有数据集
"""

import pandas as pd
import numpy as np
import os
import json
import pickle
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score
import warnings
warnings.filterwarnings('ignore')

# 数据集攻击类型映射
dataset_info = {
    'Bot.csv': '僵尸网络攻击',
    'Brute Force -Web.csv': 'Web暴力破解攻击',
    'Brute Force -XSS.csv': '跨站脚本攻击',
    'DDOS attack-HOIC.csv': 'HOIC DDoS攻击',
    'DDOS attack-LOIC-UDP.csv': 'LOIC UDP DDoS攻击',
    'DDoS attacks-LOIC-HTTP.csv': 'LOIC HTTP DDoS攻击',
    'DoS attacks-GoldenEye.csv': 'GoldenEye DoS攻击',
    'DoS attacks-Hulk.csv': 'Hulk DoS攻击',
    'DoS attacks-SlowHTTPTest.csv': 'SlowHTTPTest DoS攻击',
    'DoS attacks-Slowloris.csv': 'Slowloris DoS攻击',
    'FTP-BruteForce.csv': 'FTP暴力破解攻击',
    'Infilteration.csv': '渗透攻击',
    'SQL Injection.csv': 'SQL注入攻击',
    'SSH-Bruteforce.csv': 'SSH暴力破解攻击'
}

def clean_data(data):
    """清洗数据"""
    original_shape = data.shape
    
    # 处理缺失值
    data = data.dropna()
    
    # 处理重复数据
    data = data.drop_duplicates()
    
    # 只过滤无效数据（无穷大、NaN值）
    numeric_cols = data.select_dtypes(include=[np.number]).columns
    for col in numeric_cols:
        data = data[np.isfinite(data[col])]
        if data[col].min() >= 0:
            data = data[data[col] >= 0]
    
    print(f"  清洗完成: {original_shape} -> {data.shape}")
    return data

def normalize_data(data, feature_cols):
    """归一化数据"""
    scaler = StandardScaler()
    numeric_features = [col for col in feature_cols if col in data.select_dtypes(include=[np.number]).columns]
    
    if numeric_features:
        data[numeric_features] = scaler.fit_transform(data[numeric_features])
    
    return data, scaler, numeric_features

def train_model(X_train, y_train):
    """训练模型"""
    # 转换标签为二分类（0: 正常, 1: 异常）
    y_train_binary = np.where(y_train == 'Benign', 0, 1)
    
    # 检查是否只有一个类别
    unique_classes = np.unique(y_train_binary)
    if len(unique_classes) == 1:
        print(f"  警告: 只有一个类别，无法训练模型")
        return None
    
    # 训练XGBoost模型
    model = XGBClassifier(
        n_estimators=100,
        max_depth=6,
        learning_rate=0.1,
        random_state=42,
        n_jobs=4,
        use_label_encoder=False,
        eval_metric='logloss'
    )
    
    model.fit(X_train, y_train_binary)
    return model

def evaluate_model(model, X_test, y_test):
    """评估模型"""
    y_test_binary = np.where(y_test == 'Benign', 0, 1)
    
    y_pred = model.predict(X_test)
    y_pred_proba = model.predict_proba(X_test)[:, 1]
    
    metrics = {
        'accuracy': float(accuracy_score(y_test_binary, y_pred)),
        'precision': float(precision_score(y_test_binary, y_pred)),
        'recall': float(recall_score(y_test_binary, y_pred)),
        'f1_score': float(f1_score(y_test_binary, y_pred)),
        'auc_roc': float(roc_auc_score(y_test_binary, y_pred_proba))
    }
    
    return metrics

def analyze_source_ip(data, predictions):
    """分析攻击来源IP"""
    abnormal_mask = predictions == 1
    abnormal_data = data[abnormal_mask]
    
    if 'Source IP' in abnormal_data.columns:
        source_ip_counts = abnormal_data['Source IP'].value_counts().head(10).to_dict()
    else:
        source_ip_counts = {}
    
    return source_ip_counts

def analyze_port_protocol(data, predictions):
    """分析端口和协议"""
    abnormal_mask = predictions == 1
    abnormal_data = data[abnormal_mask]
    
    port_stats = {}
    protocol_stats = {}
    
    # 分析目标端口
    if 'Dst Port' in abnormal_data.columns:
        port_stats = abnormal_data['Dst Port'].value_counts().head(10).to_dict()
    elif 'Destination Port' in abnormal_data.columns:
        port_stats = abnormal_data['Destination Port'].value_counts().head(10).to_dict()
    
    # 分析协议
    if 'Protocol' in abnormal_data.columns:
        protocol_stats = abnormal_data['Protocol'].value_counts().to_dict()
    
    return port_stats, protocol_stats

def analyze_traffic_features(data, predictions):
    """分析流量特征"""
    abnormal_mask = predictions == 1
    abnormal_data = data[abnormal_mask]
    normal_mask = predictions == 0
    normal_data = data[normal_mask]
    
    feature_analysis = {}
    
    # 关键流量特征字段
    key_features = [
        'Flow Duration', 'Tot Fwd Pkts', 'Tot Bwd Pkts',
        'TotLen Fwd Pkts', 'TotLen Bwd Pkts', 'Flow Byts/s', 'Flow Pkts/s'
    ]
    
    for feature in key_features:
        if feature in data.columns:
            feature_analysis[feature] = {
                'abnormal_mean': float(abnormal_data[feature].mean()) if len(abnormal_data) > 0 else 0,
                'abnormal_std': float(abnormal_data[feature].std()) if len(abnormal_data) > 0 else 0,
                'normal_mean': float(normal_data[feature].mean()) if len(normal_data) > 0 else 0,
                'normal_std': float(normal_data[feature].std()) if len(normal_data) > 0 else 0
            }
    
    return feature_analysis

def analyze_attack_types(data, predictions):
    """分析攻击类型分布"""
    abnormal_mask = predictions == 1
    abnormal_data = data[abnormal_mask]
    
    attack_type_stats = {}
    
    # 如果数据集中有Label列，分析攻击类型分布
    if 'Label' in abnormal_data.columns:
        # 排除正常流量(Benign)，统计攻击类型
        attack_data = abnormal_data[abnormal_data['Label'] != 'Benign']
        attack_type_stats = attack_data['Label'].value_counts().to_dict()
    
    return attack_type_stats

def get_port_service_mapping():
    """获取端口服务映射"""
    return {
        20: 'FTP-DATA', 21: 'FTP', 22: 'SSH', 23: 'Telnet',
        25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3',
        143: 'IMAP', 443: 'HTTPS', 445: 'SMB', 3306: 'MySQL',
        3389: 'RDP', 5432: 'PostgreSQL', 8080: 'HTTP-Proxy',
        8443: 'HTTPS-Alt'
    }

def process_dataset(file_path, output_dir):
    """处理单个数据集"""
    file_name = os.path.basename(file_path)
    print(f"\n处理数据集: {file_name}")
    
    # 创建输出目录
    dataset_output = os.path.join(output_dir, file_name.replace('.csv', ''))
    os.makedirs(dataset_output, exist_ok=True)
    
    # 1. 加载数据
    print("  加载数据...")
    data = pd.read_csv(file_path)
    
    # 2. 数据清洗
    print("  清洗数据...")
    cleaned_data = clean_data(data.copy())
    
    # 3. 特征选择
    feature_cols = [col for col in cleaned_data.columns if col != 'Label' and cleaned_data[col].dtype in ['int64', 'float64']]
    
    # 4. 归一化
    print("  归一化数据...")
    normalized_data, scaler, numeric_features = normalize_data(cleaned_data.copy(), feature_cols)
    
    # 5. 训练模型
    print("  训练模型...")
    if 'Label' in cleaned_data.columns and len(cleaned_data) > 0:
        # 分割数据
        X = normalized_data[numeric_features]
        y = cleaned_data['Label']
        
        # 检查类别数量
        unique_labels = y.unique()
        if len(unique_labels) >= 2:
            X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
            
            # 训练模型
            model = train_model(X_train, y_train)
            
            if model is not None:
                # 评估模型
                print("  评估模型...")
                metrics = evaluate_model(model, X_test, y_test)
                
                # 预测
                print("  预测数据...")
                predictions = model.predict(X)
                predictions_proba = model.predict_proba(X)[:, 1]
                
                # 统计
                abnormal_count = int(sum(predictions == 1))
                total_count = len(predictions)
                abnormal_rate = float(abnormal_count / total_count * 100)
                
                # 分析攻击来源
                print("  分析攻击来源...")
                source_ip_stats = analyze_source_ip(cleaned_data, predictions)
                port_stats, protocol_stats = analyze_port_protocol(cleaned_data, predictions)
                
                # 分析流量特征
                print("  分析流量特征...")
                feature_analysis = analyze_traffic_features(cleaned_data, predictions)
                
                # 分析攻击类型
                print("  分析攻击类型...")
                attack_type_stats = analyze_attack_types(cleaned_data, predictions)
                
                # 保存结果
                results = {
                    'file_name': file_name,
                    'attack_type': dataset_info.get(file_name, '未知攻击类型'),
                    'original_shape': list(data.shape),
                    'cleaned_shape': list(cleaned_data.shape),
                    'feature_count': len(numeric_features),
                    'metrics': metrics,
                    'abnormal_count': abnormal_count,
                    'total_count': total_count,
                    'abnormal_rate': abnormal_rate,
                    'source_ip_stats': source_ip_stats,
                    'port_stats': port_stats,
                    'protocol_stats': protocol_stats,
                    'feature_analysis': feature_analysis,
                    'attack_type_stats': attack_type_stats,
                    'label_distribution': cleaned_data['Label'].value_counts().to_dict()
                }
                
                # 保存模型
                model_path = os.path.join(dataset_output, 'model.pkl')
                with open(model_path, 'wb') as f:
                    pickle.dump(model, f)
                
                # 保存scaler
                scaler_path = os.path.join(dataset_output, 'scaler.pkl')
                with open(scaler_path, 'wb') as f:
                    pickle.dump(scaler, f)
                
                # 保存清洗后的数据
                cleaned_data_path = os.path.join(dataset_output, 'cleaned_data.pkl')
                cleaned_data.to_pickle(cleaned_data_path)
                
                # 保存预测结果
                predictions_path = os.path.join(dataset_output, 'predictions.pkl')
                with open(predictions_path, 'wb') as f:
                    pickle.dump({'predictions': predictions, 'probabilities': predictions_proba}, f)
                
                # 保存分析结果
                results_path = os.path.join(dataset_output, 'results.json')
                with open(results_path, 'w', encoding='utf-8') as f:
                    json.dump(results, f, ensure_ascii=False, indent=2)
                
                print(f"  完成! 异常率: {abnormal_rate:.2f}%")
                return results
            else:
                print(f"  跳过: 只有一个类别")
        else:
            print(f"  跳过: 只有一个标签类别")
    else:
        print(f"  跳过: 无Label列或数据为空")
    
    return None

def main():
    """主函数"""
    print("=" * 60)
    print("离线数据处理 - 预处理所有数据集")
    print("=" * 60)
    
    # 数据集目录
    dataset_dir = '数据集/CSE-CIC-IDS2018'
    output_dir = 'processed_data'
    
    # 创建输出目录
    os.makedirs(output_dir, exist_ok=True)
    
    # 获取所有CSV文件
    csv_files = [f for f in os.listdir(dataset_dir) if f.endswith('.csv')]
    
    print(f"\n找到 {len(csv_files)} 个数据集文件")
    
    # 处理每个数据集
    all_results = {}
    for csv_file in csv_files:
        file_path = os.path.join(dataset_dir, csv_file)
        result = process_dataset(file_path, output_dir)
        if result:
            all_results[csv_file] = result
    
    # 保存总览结果
    summary_path = os.path.join(output_dir, 'summary.json')
    with open(summary_path, 'w', encoding='utf-8') as f:
        json.dump(all_results, f, ensure_ascii=False, indent=2)
    
    print("\n" + "=" * 60)
    print(f"处理完成! 共处理 {len(all_results)} 个数据集")
    print(f"结果保存在: {output_dir}")
    print("=" * 60)

if __name__ == '__main__':
    main()
