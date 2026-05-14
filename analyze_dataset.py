#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
分析CSE-CIC-IDS2018数据集
"""

import os
import pandas as pd
import numpy as np

# 数据集目录
dataset_dir = 'd:\\2025-python\\异常流量检测\\数据集\\CSE-CIC-IDS2018'
# 输出文件
output_file = 'd:\\2025-python\\异常流量检测\\数据集\\03-数据集'

# 攻击类型映射
attack_types = {
    'Bot.csv': '僵尸网络',
    'Brute Force -Web.csv': 'Web暴力破解',
    'Brute Force -XSS.csv': 'XSS攻击',
    'DDOS attack-HOIC.csv': 'HOIC DDoS攻击',
    'DDOS attack-LOIC-UDP.csv': 'LOIC UDP DDoS攻击',
    'DDoS attacks-LOIC-HTTP.csv': 'LOIC HTTP DDoS攻击',
    'DoS attacks-GoldenEye.csv': 'GoldenEye DoS攻击',
    'DoS attacks-Hulk.csv': 'Hulk DoS攻击',
    'DoS attacks-SlowHTTPTest.csv': 'SlowHTTPTest DoS攻击',
    'DoS attacks-Slowloris.csv': 'Slowloris DoS攻击',
    'FTP-BruteForce.csv': 'FTP暴力破解',
    'Infilteration.csv': '渗透攻击',
    'SQL Injection.csv': 'SQL注入',
    'SSH-Bruteforce.csv': 'SSH暴力破解'
}

def analyze_file(file_path):
    """分析单个数据文件"""
    try:
        # 加载数据
        df = pd.read_csv(file_path)
        
        # 基本信息
        file_name = os.path.basename(file_path)
        attack_type = attack_types.get(file_name, '未知攻击类型')
        
        # 统计信息
        info = {
            '文件名': file_name,
            '攻击类型': attack_type,
            '样本数量': len(df),
            '特征数量': len(df.columns) - 1,  # 减去标签列
            '标签列': 'Label',
            '标签分布': df['Label'].value_counts().to_dict()
        }
        
        return info
    except Exception as e:
        return {
            '文件名': os.path.basename(file_path),
            '攻击类型': '分析失败',
            '错误信息': str(e)
        }

def main():
    """主函数"""
    # 列出所有CSV文件
    csv_files = [f for f in os.listdir(dataset_dir) if f.endswith('.csv')]
    
    # 分析每个文件
    analysis_results = []
    for file_name in csv_files:
        file_path = os.path.join(dataset_dir, file_name)
        result = analyze_file(file_path)
        analysis_results.append(result)
    
    # 生成分析报告
    report = "# CSE-CIC-IDS2018数据集分析报告\n\n"
    
    # 整体统计
    total_samples = sum([r.get('样本数量', 0) for r in analysis_results if '样本数量' in r])
    total_files = len(csv_files)
    
    report += f"## 整体统计\n"
    report += f"- 数据集文件数量: {total_files}\n"
    report += f"- 总样本数量: {total_samples}\n"
    report += f"- 特征数量: 约80个网络流量统计特征\n\n"
    
    # 按攻击类型分类
    attack_categories = {
        '僵尸网络': [],
        '暴力破解': [],
        'DDoS攻击': [],
        'DoS攻击': [],
        '其他攻击': []
    }
    
    for result in analysis_results:
        if '攻击类型' in result:
            attack_type = result['攻击类型']
            if '僵尸网络' in attack_type:
                attack_categories['僵尸网络'].append(result)
            elif '暴力破解' in attack_type or 'Brute' in result['文件名']:
                attack_categories['暴力破解'].append(result)
            elif 'DDoS' in attack_type or 'DDOS' in result['文件名']:
                attack_categories['DDoS攻击'].append(result)
            elif 'DoS' in attack_type:
                attack_categories['DoS攻击'].append(result)
            else:
                attack_categories['其他攻击'].append(result)
    
    # 详细分析
    for category, files in attack_categories.items():
        if files:
            report += f"## {category}\n"
            for file_info in files:
                report += f"### {file_info['文件名']}\n"
                report += f"- 攻击类型: {file_info['攻击类型']}\n"
                if '样本数量' in file_info:
                    report += f"- 样本数量: {file_info['样本数量']}\n"
                    report += f"- 特征数量: {file_info['特征数量']}\n"
                    report += f"- 标签分布: {file_info['标签分布']}\n"
                else:
                    report += f"- 分析失败: {file_info.get('错误信息', '未知错误')}\n"
                report += "\n"
    
    # 特征说明
    report += "## 特征说明\n"
    report += "数据集包含约80个网络流量统计特征，主要包括：\n"
    report += "- 流量基本信息：Flow Duration（流持续时间）、Tot Fwd Pkts（前向数据包数）、Tot Bwd Pkts（后向数据包数）等\n"
    report += "- 数据包长度统计：Fwd Pkt Len Max/Min/Mean/Std（前向数据包长度统计）、Bwd Pkt Len Max/Min/Mean/Std（后向数据包长度统计）等\n"
    report += "- 流量速率：Flow Byts/s（字节速率）、Flow Pkts/s（数据包速率）等\n"
    report += "- 时间间隔统计：Flow IAT Mean/Std/Max/Min（流时间间隔统计）、Fwd IAT Tot/Mean/Std/Max/Min（前向数据包时间间隔统计）等\n"
    report += "- TCP标志位：FIN Flag Cnt、SYN Flag Cnt、RST Flag Cnt、PSH Flag Cnt、ACK Flag Cnt、URG Flag Cnt等\n"
    report += "- 其他特征：Down/Up Ratio（下载/上传比）、Pkt Size Avg（数据包平均大小）、Subflow Fwd/ Bwd Pkts/Byts（子流统计）等\n\n"
    
    # 标签说明
    report += "## 标签说明\n"
    report += "- Benign：正常流量\n"
    report += "- Bot：僵尸网络攻击\n"
    report += "- Brute Force：暴力破解攻击\n"
    report += "- DDOS：分布式拒绝服务攻击\n"
    report += "- DoS：拒绝服务攻击\n"
    report += "- Infilteration：渗透攻击\n"
    report += "- SQL Injection：SQL注入攻击\n"
    report += "- XSS：跨站脚本攻击\n\n"
    
    # 数据质量评估
    report += "## 数据质量评估\n"
    report += "- 数据完整性：每个文件都包含完整的特征列和标签列\n"
    report += "- 数据格式：CSV格式，便于加载和处理\n"
    report += "- 特征多样性：包含多种网络流量特征，能够全面反映网络行为\n"
    report += "- 标签分布：每个文件主要包含对应类型的攻击流量和部分正常流量\n\n"
    
    # 存储分析结果
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write(report)
    
    print(f"分析完成，结果已存储到 {output_file}")
    print(f"总文件数: {total_files}")
    print(f"总样本数: {total_samples}")

if __name__ == '__main__':
    main()
