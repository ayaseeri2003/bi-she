#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
完整预处理脚本 - 处理所有数据集、生成模型、预先生成分析结果和图表
"""

import os
import sys
import pandas as pd
import numpy as np

# 添加src目录到Python路径
sys.path.append(os.path.join(os.path.dirname(__file__), 'src'))

from data_preprocessing.data_processor import DataProcessor
from anomaly_detection.anomaly_detector import AnomalyDetector
from source_analysis.source_analyzer import SourceAnalyzer

def process_dataset(file_path, output_dir='processed_data'):
    """处理单个数据集"""
    file_name = os.path.basename(file_path).replace('.csv', '')
    print(f"\n=== 处理数据集: {file_name} ===")
    
    # 确保输出目录存在
    os.makedirs(output_dir, exist_ok=True)
    
    # 加载数据
    print("正在加载数据...")
    try:
        data = pd.read_csv(file_path, nrows=50000)  # 限制行数
        print(f"加载完成，数据形状: {data.shape}")
    except Exception as e:
        print(f"加载数据失败: {e}")
        return None
    
    # 检查Label列是否存在
    if 'Label' not in data.columns:
        print("错误：数据集中没有Label列")
        return None
    
    # 初始化数据处理器
    data_processor = DataProcessor()
    
    # 清洗数据
    print("正在清洗数据...")
    try:
        cleaned_data = data_processor.clean_data(data)
        print(f"清洗完成，剩余样本: {cleaned_data.shape[0]}")
    except Exception as e:
        print(f"数据清洗失败: {e}")
        return None
    
    # 检查清洗后的数据量
    if len(cleaned_data) < 10:
        print("错误：清洗后样本数量过少，无法训练")
        return None
    
    # 保存清洗后的数据
    output_file = os.path.join(output_dir, f'{file_name}_cleaned.csv')
    cleaned_data.to_csv(output_file, index=False)
    print(f"清洗后的数据已保存到: {output_file}")
    
    return cleaned_data, file_name

def train_model_on_dataset(cleaned_data, file_name, model_type='多分类模型'):
    """在清洗后的数据上训练模型"""
    print(f"\n=== 训练模型: {file_name} ===")
    
    # 初始化数据处理器
    data_processor = DataProcessor()
    
    # 选择特征列
    feature_cols = [col for col in cleaned_data.columns if col != 'Label']
    
    # 归一化数据
    print("正在归一化数据...")
    try:
        # 禁用缓存，避免数据长度不一致
        normalized_data = data_processor.normalize_data(cleaned_data, feature_cols, use_cache=False)
    except Exception as e:
        print(f"数据归一化失败: {e}")
        return None
    
    # 分割数据
    print("正在分割数据...")
    try:
        X_train, X_test, y_train, y_test = data_processor.split_data(normalized_data, 'Label')
        print(f"分割完成，训练集: {X_train.shape}, 测试集: {X_test.shape}")
    except Exception as e:
        print(f"数据分割失败: {e}")
        return None
    
    # 初始化异常检测器
    anomaly_detector = AnomalyDetector()
    
    # 训练模型
    print(f"正在训练{model_type}...")
    try:
        # 禁用缓存，避免数据长度不一致
        if model_type == '二分类模型':
            model = anomaly_detector.train_binary_classifier(X_train, y_train, use_cache=False)
        elif model_type == '多分类模型':
            model = anomaly_detector.train_multi_classifier(X_train, y_train, use_cache=False)
        elif model_type == '集成模型':
            model = anomaly_detector.train_ensemble_model(X_train, y_train, use_cache=False)
        else:
            print("错误：无效的模型类型")
            return None
    except Exception as e:
        print(f"模型训练失败: {e}")
        return None
    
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
    model_name = f"{model_type.replace(' ', '_').lower()}_{file_name}"
    anomaly_detector.save_model(model, model_name)
    print(f"模型已保存到: models/{model_name}.pkl")
    
    # 保存评估结果
    results_dir = 'results'
    os.makedirs(results_dir, exist_ok=True)
    metrics_file = os.path.join(results_dir, f'{file_name}_metrics.txt')
    with open(metrics_file, 'w', encoding='utf-8') as f:
        f.write(f"模型: {model_name}\n")
        f.write(f"数据集: {file_name}\n")
        f.write(f"训练集大小: {X_train.shape}\n")
        f.write(f"测试集大小: {X_test.shape}\n")
        f.write("\n模型评估结果:\n")
        for metric, value in metrics.items():
            f.write(f"  {metric}: {value:.4f}\n")
    print(f"评估结果已保存到: {metrics_file}")
    
    return model, normalized_data, feature_cols

def predict_and_analyze(model, normalized_data, cleaned_data, feature_cols, file_name):
    """使用模型进行预测和分析"""
    print(f"\n=== 预测和分析: {file_name} ===")
    
    # 初始化异常检测器
    anomaly_detector = AnomalyDetector()
    
    # 提取特征
    X = normalized_data[feature_cols]
    
    # 预测
    print("正在进行预测...")
    y_pred, y_pred_proba = anomaly_detector.predict(model, X)
    
    # 创建预测结果数据，确保长度一致
    prediction_data = normalized_data[feature_cols].copy()
    prediction_data['Prediction'] = y_pred
    if y_pred_proba is not None:
        if len(y_pred_proba.shape) > 1 and y_pred_proba.shape[1] > 1:
            prediction_data['Confidence'] = y_pred_proba[:, 1]
        else:
            prediction_data['Confidence'] = y_pred_proba
    else:
        prediction_data['Confidence'] = 0
    
    # 添加原始Label列（如果存在）
    if 'Label' in cleaned_data.columns:
        # 确保长度一致
        min_len = min(len(prediction_data), len(cleaned_data))
        prediction_data['Label'] = cleaned_data['Label'].values[:min_len]
    
    # 保存预测结果
    results_dir = 'results'
    output_file = os.path.join(results_dir, f'{file_name}_predictions.csv')
    prediction_data.to_csv(output_file, index=False)
    print(f"预测结果已保存到: {output_file}")
    
    # 统计异常流量
    abnormal_count = sum(y_pred == 1)
    total_count = len(y_pred)
    abnormal_rate = (abnormal_count / total_count) * 100
    
    print(f"总流量数: {total_count}")
    print(f"异常流量数: {abnormal_count}")
    print(f"异常率: {abnormal_rate:.2f}%")
    
    # 保存统计信息
    stats_file = os.path.join(results_dir, f'{file_name}_stats.txt')
    with open(stats_file, 'w', encoding='utf-8') as f:
        f.write(f"数据集: {file_name}\n")
        f.write(f"总流量数: {total_count}\n")
        f.write(f"异常流量数: {abnormal_count}\n")
        f.write(f"异常率: {abnormal_rate:.2f}%\n")
    print(f"统计信息已保存到: {stats_file}")
    
    # 攻击来源分析
    print("正在进行攻击来源分析...")
    try:
        source_analyzer = SourceAnalyzer()
        pred_labels = prediction_data['Prediction'].values
        
        # 分析源IP地址
        source_ip_stats = source_analyzer.analyze_source_ip(prediction_data, pred_labels)
        
        # 分析端口和协议
        port_stats, protocol_stats = source_analyzer.analyze_port_protocol(prediction_data, pred_labels)
        
        # 分析时间分布
        time_stats = source_analyzer.analyze_time_distribution(prediction_data, pred_labels)
        
        # 生成统计报告
        report = source_analyzer.generate_statistics_report(
            source_ip_stats, port_stats, protocol_stats, time_stats
        )
        
        # 保存统计报告
        report_file = os.path.join(results_dir, f'{file_name}_analysis_report.txt')
        with open(report_file, 'w', encoding='utf-8') as f:
            f.write(f"攻击来源分析报告 - {file_name}\n")
            f.write("=" * 50 + "\n\n")
            f.write(f"可疑源IP数量: {report['summary']['total_suspicious_ips']}\n")
            f.write(f"异常流量总数: {report['summary']['total_abnormal_flows']}\n")
            f.write(f"Top IP贡献度: {report['summary']['top_ip_contribution']:.2f}%\n\n")
            
            f.write("Top 10 可疑源IP:\n")
            for ip_info in report['top_source_ips']:
                f.write(f"  {ip_info}\n")
            f.write("\n")
            
            f.write("Top 10 目标端口:\n")
            for port_info in report['top_ports']:
                f.write(f"  {port_info}\n")
            f.write("\n")
            
            f.write("协议分布:\n")
            for protocol_info in report['protocol_distribution']:
                f.write(f"  {protocol_info}\n")
        print(f"分析报告已保存到: {report_file}")
        
        # 生成图表
        print("正在生成图表...")
        charts_dir = os.path.join('results', 'charts')
        os.makedirs(charts_dir, exist_ok=True)
        
        # 绘制源IP地址分布饼图
        source_analyzer.plot_source_ip_distribution(source_ip_stats, save_path=os.path.join(charts_dir, f'{file_name}_source_ip.png'))
        
        # 绘制目标端口分布柱状图
        source_analyzer.plot_port_distribution(port_stats, save_path=os.path.join(charts_dir, f'{file_name}_port.png'))
        
        # 绘制协议分布饼图
        source_analyzer.plot_protocol_distribution(protocol_stats, save_path=os.path.join(charts_dir, f'{file_name}_protocol.png'))
        
        # 绘制时间分布折线图
        if time_stats is not None:
            source_analyzer.plot_time_distribution(time_stats, save_path=os.path.join(charts_dir, f'{file_name}_time.png'))
        
        print(f"图表已保存到: {charts_dir}")
        
    except Exception as e:
        print(f"攻击来源分析失败: {e}")
    
    return prediction_data

def main():
    """主函数"""
    # 数据集目录
    dataset_dir = 'D:\\大学课程相关\\毕设\\代码\\数据集\\CSE-CIC-IDS2018'
    
    # 确保所有必要的目录存在
    os.makedirs('models', exist_ok=True)
    os.makedirs('results', exist_ok=True)
    os.makedirs('processed_data', exist_ok=True)
    
    # 列出所有CSV文件
    csv_files = [f for f in os.listdir(dataset_dir) if f.endswith('.csv')]
    
    if not csv_files:
        print("错误：数据集目录中没有找到CSV文件")
        return
    
    print(f"发现 {len(csv_files)} 个数据集文件:")
    for file in csv_files:
        file_path = os.path.join(dataset_dir, file)
        file_size = os.path.getsize(file_path) / (1024 * 1024)  # MB
        print(f"  - {file} ({file_size:.2f} MB)")
    
    # 遍历所有文件进行处理
    success_count = 0
    total_count = len(csv_files)
    
    for file_name in csv_files:
        file_path = os.path.join(dataset_dir, file_name)
        
        try:
            # 处理数据集
            result = process_dataset(file_path)
            if result is None:
                continue
            
            cleaned_data, dataset_name = result
            
            # 训练模型
            model_result = train_model_on_dataset(cleaned_data, dataset_name)
            if model_result is None:
                continue
            
            model, normalized_data, feature_cols = model_result
            
            # 预测和分析
            predict_and_analyze(model, normalized_data, cleaned_data, feature_cols, dataset_name)
            
            success_count += 1
            
            # 释放内存
            del cleaned_data, normalized_data, model
            import gc
            gc.collect()
            
        except Exception as e:
            print(f"处理 {file_name} 时发生错误: {e}")
            continue
    
    print(f"\n=== 处理完成 ===")
    print(f"成功处理: {success_count}/{total_count}")
    print(f"生成的文件:")
    print(f"  - 清洗后的数据: processed_data/")
    print(f"  - 训练好的模型: models/")
    print(f"  - 预测结果: results/")
    print(f"  - 分析报告: results/")
    print(f"  - 可视化图表: results/charts/")

if __name__ == '__main__':
    main()
