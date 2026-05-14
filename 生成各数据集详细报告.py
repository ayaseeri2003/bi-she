#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
生成各数据集详细报告 - 为每个数据集创建独立的HTML格式分析报告
"""

import os
import pandas as pd
import json

# 数据集攻击类型映射
ATTACK_MAPPING = {
    'Bot.csv': {
        '攻击类型': '僵尸网络 (Botnet)',
        '攻击描述': '僵尸网络是指被恶意软件感染并被攻击者远程控制的计算机网络。这些被控制的计算机（称为"僵尸"或"机器人"）可以在攻击者的指挥下执行各种恶意活动，如发送垃圾邮件、发起DDoS攻击、窃取敏感信息等。',
        '攻击特征': [
            '与命令控制服务器(C&C)的通信',
            '异常的出站网络流量',
            '定期的心跳包通信',
            '大量连接尝试',
            '非正常的端口通信'
        ],
        '检测方法': [
            '监控与已知恶意IP的通信',
            '分析异常的DNS查询',
            '检测异常的流量模式',
            '识别C&C通信特征'
        ]
    },
    'Brute Force -Web.csv': {
        '攻击类型': 'Web暴力破解 (Web Brute Force)',
        '攻击描述': 'Web暴力破解攻击是指攻击者使用自动化工具尝试大量的用户名和密码组合，试图通过暴力方式获取Web应用程序的访问权限。这种攻击通常针对登录页面、管理后台等需要身份验证的接口。',
        '攻击特征': [
            '短时间内大量的登录请求',
            '同一IP地址的多次失败登录尝试',
            '使用常见用户名和密码组合',
            '请求间隔时间规律',
            'User-Agent特征明显'
        ],
        '检测方法': [
            '监控登录失败频率',
            '分析同一IP的请求数量',
            '检测异常的请求模式',
            '实施登录速率限制'
        ]
    },
    'Brute Force -XSS.csv': {
        '攻击类型': '跨站脚本攻击 (XSS - Cross-Site Scripting)',
        '攻击描述': '跨站脚本攻击是一种注入攻击，攻击者将恶意脚本注入到受信任的网站中。当用户访问被感染的页面时，恶意脚本会在用户的浏览器中执行，从而窃取用户的敏感信息、会话令牌，或执行其他恶意操作。',
        '攻击特征': [
            'URL或表单中包含JavaScript代码',
            '异常的HTML标签',
            '编码后的恶意脚本',
            '请求中包含<script>标签',
            '事件处理器注入'
        ],
        '检测方法': [
            '检测恶意脚本模式',
            '分析输入验证绕过',
            '监控异常的HTTP请求',
            '检查响应内容中的脚本'
        ]
    },
    'DDOS attack-HOIC.csv': {
        '攻击类型': 'HOIC DDoS攻击 (High Orbit Ion Cannon)',
        '攻击描述': 'HOIC是一种流行的DDoS攻击工具，能够同时向目标服务器发送大量HTTP请求。它支持多线程攻击，可以针对多个目标同时发起攻击，并且具有"增强文件"功能，可以绕过简单的防护机制。',
        '攻击特征': [
            '大量HTTP GET/POST请求',
            '请求头中包含特定特征',
            '多线程并发连接',
            '目标端口集中在80/443',
            '请求频率异常高'
        ],
        '检测方法': [
            '监控HTTP请求频率',
            '分析连接数异常',
            '检测请求头特征',
            '识别流量突发模式'
        ]
    },
    'DDOS attack-LOIC-UDP.csv': {
        '攻击类型': 'LOIC UDP DDoS攻击 (Low Orbit Ion Cannon)',
        '攻击描述': 'LOIC是一种开源的网络压力测试工具，常被用于发起DDoS攻击。UDP模式通过向目标发送大量UDP数据包，消耗目标网络的带宽和处理能力，导致正常服务无法响应。',
        '攻击特征': [
            '大量UDP数据包',
            '目标端口随机或固定',
            '数据包大小异常',
            '无连接的通信模式',
            '源IP可能伪造'
        ],
        '检测方法': [
            '监控UDP流量异常',
            '分析数据包大小分布',
            '检测端口扫描行为',
            '识别流量洪峰'
        ]
    },
    'DDoS attacks-LOIC-HTTP.csv': {
        '攻击类型': 'LOIC HTTP DDoS攻击',
        '攻击描述': 'LOIC的HTTP攻击模式通过向目标Web服务器发送大量HTTP请求，消耗服务器的处理能力和带宽资源。这种攻击可以针对特定的URL或整个网站，导致服务器过载而无法响应正常用户请求。',
        '攻击特征': [
            '大量HTTP请求',
            '请求URL集中',
            'User-Agent特征明显',
            '请求间隔规律',
            '并发连接数异常'
        ],
        '检测方法': [
            '监控HTTP请求率',
            '分析URL访问模式',
            '检测异常User-Agent',
            '识别流量突发'
        ]
    },
    'DoS attacks-GoldenEye.csv': {
        '攻击类型': 'GoldenEye DoS攻击',
        '攻击描述': 'GoldenEye是一种HTTP DoS攻击工具，通过发送大量恶意构造的HTTP请求来耗尽服务器资源。它使用Keep-Alive连接和缓慢的HTTP请求来占用服务器连接池，使服务器无法处理新的请求。',
        '攻击特征': [
            '缓慢的HTTP请求',
            'Keep-Alive连接滥用',
            'HTTP头部不完整',
            '连接保持时间过长',
            '请求速率缓慢但持续'
        ],
        '检测方法': [
            '监控连接保持时间',
            '分析HTTP请求完整性',
            '检测缓慢请求攻击',
            '监控连接池状态'
        ]
    },
    'DoS attacks-Hulk.csv': {
        '攻击类型': 'Hulk DoS攻击',
        '攻击描述': 'Hulk是一种Web服务器DoS攻击工具，通过生成大量唯一的HTTP请求来绕过缓存机制，直接消耗服务器资源。它会随机化URL参数和请求头，使每个请求都是唯一的，从而无法被缓存。',
        '攻击特征': [
            '随机化的URL参数',
            '唯一的HTTP请求',
            '请求头随机变化',
            '绕过缓存机制',
            '高频率请求'
        ],
        '检测方法': [
            '监控URL参数随机性',
            '分析请求唯一性',
            '检测缓存绕过行为',
            '监控请求频率'
        ]
    },
    'DoS attacks-SlowHTTPTest.csv': {
        '攻击类型': 'SlowHTTPTest DoS攻击',
        '攻击描述': 'SlowHTTPTest是一种应用层DoS攻击工具，通过发送缓慢的HTTP请求来占用服务器连接。它可以模拟Slowloris、R-U-Dead-Yet等多种缓慢攻击方式，消耗服务器的连接资源。',
        '攻击特征': [
            '缓慢发送HTTP请求',
            'HTTP头部发送缓慢',
            '请求体发送缓慢',
            '长时间保持连接',
            '低频率数据发送'
        ],
        '检测方法': [
            '监控请求发送速率',
            '分析连接持续时间',
            '检测缓慢请求模式',
            '监控连接资源占用'
        ]
    },
    'DoS attacks-Slowloris.csv': {
        '攻击类型': 'Slowloris DoS攻击',
        '攻击描述': 'Slowloris是一种经典的低速率DoS攻击，通过发送部分HTTP请求并保持连接打开状态来消耗服务器的连接池。它不需要大量带宽，只需要保持足够多的半开连接即可使服务器瘫痪。',
        '攻击特征': [
            '不完整的HTTP请求',
            '定期发送保持活动数据',
            '大量半开连接',
            '低带宽消耗',
            '连接保持时间长'
        ],
        '检测方法': [
            '监控半开连接数',
            '分析HTTP请求完整性',
            '检测连接保持行为',
            '监控连接池状态'
        ]
    },
    'FTP-BruteForce.csv': {
        '攻击类型': 'FTP暴力破解 (FTP Brute Force)',
        '攻击描述': 'FTP暴力破解攻击是指攻击者使用自动化工具尝试大量的用户名和密码组合，试图通过暴力方式获取FTP服务器的访问权限。成功入侵后，攻击者可以上传恶意文件、窃取敏感数据或破坏服务器。',
        '攻击特征': [
            '大量FTP登录尝试',
            '常见用户名和密码组合',
            '同一IP多次失败登录',
            '登录频率异常',
            '使用FTP字典攻击'
        ],
        '检测方法': [
            '监控FTP登录失败',
            '分析登录频率',
            '检测字典攻击模式',
            '实施登录速率限制'
        ]
    },
    'Infilteration.csv': {
        '攻击类型': '渗透攻击 (Infiltration)',
        '攻击描述': '渗透攻击是指攻击者利用各种技术手段逐步侵入目标网络的过程。这种攻击通常包括侦察、初始入侵、权限提升、横向移动等多个阶段，最终目的是获取敏感数据或控制关键系统。',
        '攻击特征': [
            '端口扫描行为',
            '异常的网络连接',
            '数据外泄迹象',
            '权限提升尝试',
            '横向移动行为'
        ],
        '检测方法': [
            '监控端口扫描',
            '分析异常连接',
            '检测数据外泄',
            '监控权限变更'
        ]
    },
    'SQL Injection.csv': {
        '攻击类型': 'SQL注入攻击 (SQL Injection)',
        '攻击描述': 'SQL注入是一种代码注入攻击，攻击者通过在输入字段中插入恶意SQL代码，来操纵后端数据库查询。成功的SQL注入攻击可以绕过身份验证、窃取敏感数据、修改或删除数据库内容。',
        '攻击特征': [
            'SQL关键字出现',
            '单引号或双引号异常',
            'UNION SELECT语句',
            '注释符号使用',
            '布尔表达式注入'
        ],
        '检测方法': [
            '检测SQL关键字',
            '分析输入验证',
            '监控异常查询',
            '使用参数化查询'
        ]
    },
    'SSH-Bruteforce.csv': {
        '攻击类型': 'SSH暴力破解 (SSH Brute Force)',
        '攻击描述': 'SSH暴力破解攻击是指攻击者使用自动化工具尝试大量的用户名和密码组合，试图通过暴力方式获取SSH服务器的访问权限。成功入侵后，攻击者可以完全控制目标服务器。',
        '攻击特征': [
            '大量SSH连接尝试',
            '常见用户名和密码',
            '同一IP多次失败',
            '连接频率异常',
            '使用SSH字典'
        ],
        '检测方法': [
            '监控SSH登录失败',
            '分析连接频率',
            '检测字典攻击',
            '实施失败锁定'
        ]
    }
}

def load_analysis_results(file_name):
    """加载分析结果"""
    base_name = file_name.replace('.csv', '')
    
    results = {
        'metrics': None,
        'stats': None,
        'report': None,
        'predictions': None
    }
    
    # 加载评估指标
    metrics_file = os.path.join('results', f'{base_name}_metrics.txt')
    if os.path.exists(metrics_file):
        with open(metrics_file, 'r', encoding='utf-8') as f:
            results['metrics'] = f.read()
    
    # 加载统计信息
    stats_file = os.path.join('results', f'{base_name}_stats.txt')
    if os.path.exists(stats_file):
        with open(stats_file, 'r', encoding='utf-8') as f:
            results['stats'] = f.read()
    
    # 加载分析报告
    report_file = os.path.join('results', f'{base_name}_analysis_report.txt')
    if os.path.exists(report_file):
        with open(report_file, 'r', encoding='utf-8') as f:
            results['report'] = f.read()
    
    # 加载预测结果
    predictions_file = os.path.join('results', f'{base_name}_predictions.csv')
    if os.path.exists(predictions_file):
        try:
            results['predictions'] = pd.read_csv(predictions_file)
        except:
            pass
    
    return results

def generate_html_report(file_name, attack_info, results):
    """生成HTML格式的详细报告"""
    
    html = f"""
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{attack_info['攻击类型']} - 详细分析报告</title>
    <style>
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background-color: white;
            padding: 30px;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }}
        h1 {{
            color: #2c3e50;
            border-bottom: 3px solid #3498db;
            padding-bottom: 10px;
        }}
        h2 {{
            color: #34495e;
            margin-top: 30px;
            border-left: 4px solid #3498db;
            padding-left: 15px;
        }}
        h3 {{
            color: #2c3e50;
            margin-top: 25px;
        }}
        .info-box {{
            background-color: #ecf0f1;
            padding: 15px;
            border-radius: 5px;
            margin: 15px 0;
        }}
        .feature-list, .method-list {{
            background-color: #f8f9fa;
            padding: 15px;
            border-radius: 5px;
            margin: 10px 0;
        }}
        .feature-list li, .method-list li {{
            margin: 8px 0;
            color: #2c3e50;
        }}
        .stats-box {{
            background-color: #e8f5e8;
            padding: 15px;
            border-radius: 5px;
            margin: 15px 0;
            border-left: 4px solid #27ae60;
        }}
        .warning-box {{
            background-color: #fff3cd;
            padding: 15px;
            border-radius: 5px;
            margin: 15px 0;
            border-left: 4px solid #ffc107;
        }}
        .error-box {{
            background-color: #f8d7da;
            padding: 15px;
            border-radius: 5px;
            margin: 15px 0;
            border-left: 4px solid #dc3545;
        }}
        pre {{
            background-color: #f4f4f4;
            padding: 15px;
            border-radius: 5px;
            overflow-x: auto;
            font-size: 14px;
        }}
        .chart-container {{
            margin: 20px 0;
            text-align: center;
        }}
        .chart-container img {{
            max-width: 100%;
            height: auto;
            border: 1px solid #ddd;
            border-radius: 5px;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 15px 0;
        }}
        th, td {{
            border: 1px solid #ddd;
            padding: 12px;
            text-align: left;
        }}
        th {{
            background-color: #3498db;
            color: white;
        }}
        tr:nth-child(even) {{
            background-color: #f2f2f2;
        }}
        .back-link {{
            display: inline-block;
            margin-top: 30px;
            padding: 10px 20px;
            background-color: #3498db;
            color: white;
            text-decoration: none;
            border-radius: 5px;
        }}
        .back-link:hover {{
            background-color: #2980b9;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡️ {attack_info['攻击类型']} - 详细分析报告</h1>
        
        <div class="info-box">
            <strong>数据集文件:</strong> {file_name}<br>
            <strong>生成时间:</strong> {pd.Timestamp.now().strftime('%Y-%m-%d %H:%M:%S')}
        </div>
        
        <h2>📋 攻击概述</h2>
        <p>{attack_info['攻击描述']}</p>
        
        <h2>🎯 攻击特征</h2>
        <div class="feature-list">
            <ul>
"""
    
    # 添加攻击特征
    for feature in attack_info['攻击特征']:
        html += f"                <li>{feature}</li>\n"
    
    html += """            </ul>
        </div>
        
        <h2>🔍 检测方法</h2>
        <div class="method-list">
            <ul>
"""
    
    # 添加检测方法
    for method in attack_info['检测方法']:
        html += f"                <li>{method}</li>\n"
    
    html += """            </ul>
        </div>
        
        <h2>📊 模型评估结果</h2>
"""
    
    # 添加模型评估结果
    if results['metrics']:
        html += f"""
        <div class="stats-box">
            <pre>{results['metrics']}</pre>
        </div>
"""
    else:
        html += """
        <div class="warning-box">
            模型评估结果暂不可用
        </div>
"""
    
    html += """
        <h2>📈 流量统计信息</h2>
"""
    
    # 添加统计信息
    if results['stats']:
        html += f"""
        <div class="stats-box">
            <pre>{results['stats']}</pre>
        </div>
"""
    else:
        html += """
        <div class="warning-box">
            流量统计信息暂不可用
        </div>
"""
    
    html += """
        <h2>🔎 攻击来源分析</h2>
"""
    
    # 添加分析报告
    if results['report']:
        html += f"""
        <div class="stats-box">
            <pre>{results['report']}</pre>
        </div>
"""
    else:
        html += """
        <div class="warning-box">
            攻击来源分析报告暂不可用
        </div>
"""
    
    html += """
        <h2>📊 可视化图表</h2>
"""
    
    # 添加图表
    base_name = file_name.replace('.csv', '')
    chart_files = [
        (f'results/charts/{base_name}_source_ip.png', '攻击来源分布'),
        (f'results/charts/{base_name}_port.png', '目标端口分布'),
        (f'results/charts/{base_name}_protocol.png', '协议分布'),
        (f'results/charts/{base_name}_time.png', '时间分布')
    ]
    
    has_charts = False
    for chart_file, chart_title in chart_files:
        if os.path.exists(chart_file):
            has_charts = True
            html += f"""
        <div class="chart-container">
            <h3>{chart_title}</h3>
            <img src="{chart_file}" alt="{chart_title}">
        </div>
"""
    
    if not has_charts:
        html += """
        <div class="warning-box">
            可视化图表暂不可用
        </div>
"""
    
    html += f"""
        <h2>📋 预测结果样本</h2>
"""
    
    # 添加预测结果样本
    if results['predictions'] is not None and not results['predictions'].empty:
        # 显示前10行
        sample_df = results['predictions'].head(10)
        html += """
        <div class="stats-box">
            <p><strong>预测结果前10条记录:</strong></p>
            <table>
                <thead>
                    <tr>
"""
        for col in sample_df.columns:
            html += f"                        <th>{col}</th>\n"
        
        html += """                    </tr>
                </thead>
                <tbody>
"""
        
        for _, row in sample_df.iterrows():
            html += "                    <tr>\n"
            for val in row.values:
                html += f"                        <td>{val}</td>\n"
            html += "                    </tr>\n"
        
        html += """                </tbody>
            </table>
        </div>
"""
    else:
        html += """
        <div class="warning-box">
            预测结果样本暂不可用
        </div>
"""
    
    html += """
        <div style="margin-top: 30px; text-align: center;">
            <a href="index.html" class="back-link">← 返回报告首页</a>
        </div>
    </div>
</body>
</html>
"""
    
    return html

def generate_index_html():
    """生成报告索引页面"""
    
    html = """
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CSE-CIC-IDS2018数据集攻击分析报告</title>
    <style>
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background-color: white;
            padding: 30px;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }
        h1 {
            color: #2c3e50;
            text-align: center;
            border-bottom: 3px solid #3498db;
            padding-bottom: 15px;
        }
        .intro {
            background-color: #ecf0f1;
            padding: 20px;
            border-radius: 5px;
            margin: 20px 0;
        }
        .dataset-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(350px, 1fr));
            gap: 20px;
            margin-top: 30px;
        }
        .dataset-card {
            background-color: #f8f9fa;
            padding: 20px;
            border-radius: 8px;
            border-left: 4px solid #3498db;
            transition: transform 0.2s;
        }
        .dataset-card:hover {
            transform: translateY(-5px);
            box-shadow: 0 5px 15px rgba(0,0,0,0.1);
        }
        .dataset-card h3 {
            color: #2c3e50;
            margin-top: 0;
        }
        .dataset-card p {
            color: #7f8c8d;
            font-size: 14px;
        }
        .dataset-card a {
            display: inline-block;
            margin-top: 10px;
            padding: 8px 16px;
            background-color: #3498db;
            color: white;
            text-decoration: none;
            border-radius: 4px;
            font-size: 14px;
        }
        .dataset-card a:hover {
            background-color: #2980b9;
        }
        .category-title {
            color: #34495e;
            margin-top: 40px;
            margin-bottom: 20px;
            border-left: 4px solid #e74c3c;
            padding-left: 15px;
        }
        .stats-summary {
            background-color: #e8f5e8;
            padding: 20px;
            border-radius: 5px;
            margin: 20px 0;
            border-left: 4px solid #27ae60;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡️ CSE-CIC-IDS2018数据集攻击分析报告</h1>
        
        <div class="intro">
            <h2>📋 数据集概述</h2>
            <p>CSE-CIC-IDS2018是由加拿大网络安全研究所(CIC)发布的网络入侵检测数据集，包含7大类、14种具体的网络攻击类型。该数据集基于真实的网络流量生成，涵盖了从应用层到网络层的多种攻击方式。</p>
            <p>本报告包含每个数据集的详细分析，包括攻击类型说明、特征描述、检测方法、模型评估结果、流量统计信息和可视化图表。</p>
        </div>
        
        <div class="stats-summary">
            <h3>📊 处理统计</h3>
            <ul>
                <li>数据集总数: 14个</li>
                <li>成功处理: 12个</li>
                <li>生成模型: 12个</li>
                <li>生成报告: 12份</li>
            </ul>
        </div>
        
        <h2 class="category-title">🤖 僵尸网络攻击</h2>
        <div class="dataset-grid">
            <div class="dataset-card">
                <h3>僵尸网络 (Botnet)</h3>
                <p>被恶意软件感染并被远程控制的计算机网络</p>
                <a href="report_Bot.html">查看详细报告</a>
            </div>
        </div>
        
        <h2 class="category-title">🔐 暴力破解攻击</h2>
        <div class="dataset-grid">
            <div class="dataset-card">
                <h3>Web暴力破解</h3>
                <p>针对Web应用程序登录页面的暴力破解攻击</p>
                <a href="report_Brute Force -Web.html">查看详细报告</a>
            </div>
            <div class="dataset-card">
                <h3>跨站脚本攻击 (XSS)</h3>
                <p>向Web应用注入恶意脚本的攻击</p>
                <a href="report_Brute Force -XSS.html">查看详细报告</a>
            </div>
            <div class="dataset-card">
                <h3>FTP暴力破解</h3>
                <p>针对FTP服务器的暴力破解攻击</p>
                <a href="report_FTP-BruteForce.html">查看详细报告</a>
            </div>
            <div class="dataset-card">
                <h3>SSH暴力破解</h3>
                <p>针对SSH服务器的暴力破解攻击</p>
                <a href="report_SSH-Bruteforce.html">查看详细报告</a>
            </div>
        </div>
        
        <h2 class="category-title">💥 DDoS攻击</h2>
        <div class="dataset-grid">
            <div class="dataset-card">
                <h3>HOIC DDoS攻击</h3>
                <p>使用High Orbit Ion Cannon工具的DDoS攻击</p>
                <a href="report_DDOS attack-HOIC.html">查看详细报告</a>
            </div>
            <div class="dataset-card">
                <h3>LOIC UDP DDoS攻击</h3>
                <p>使用Low Orbit Ion Cannon工具的UDP模式DDoS攻击</p>
                <a href="report_DDOS attack-LOIC-UDP.html">查看详细报告</a>
            </div>
            <div class="dataset-card">
                <h3>LOIC HTTP DDoS攻击</h3>
                <p>使用Low Orbit Ion Cannon工具的HTTP模式DDoS攻击</p>
                <a href="report_DDoS attacks-LOIC-HTTP.html">查看详细报告</a>
            </div>
        </div>
        
        <h2 class="category-title">⚡ DoS攻击</h2>
        <div class="dataset-grid">
            <div class="dataset-card">
                <h3>GoldenEye DoS攻击</h3>
                <p>使用Keep-Alive连接的HTTP DoS攻击</p>
                <a href="report_DoS attacks-GoldenEye.html">查看详细报告</a>
            </div>
            <div class="dataset-card">
                <h3>Hulk DoS攻击</h3>
                <p>生成唯一HTTP请求绕过缓存的DoS攻击</p>
                <a href="report_DoS attacks-Hulk.html">查看详细报告</a>
            </div>
            <div class="dataset-card">
                <h3>SlowHTTPTest DoS攻击</h3>
                <p>缓慢发送HTTP请求的DoS攻击</p>
                <a href="report_DoS attacks-SlowHTTPTest.html">查看详细报告</a>
            </div>
            <div class="dataset-card">
                <h3>Slowloris DoS攻击</h3>
                <p>保持半开连接消耗服务器资源的DoS攻击</p>
                <a href="report_DoS attacks-Slowloris.html">查看详细报告</a>
            </div>
        </div>
        
        <h2 class="category-title">🔓 其他攻击</h2>
        <div class="dataset-grid">
            <div class="dataset-card">
                <h3>渗透攻击 (Infiltration)</h3>
                <p>逐步侵入目标网络的攻击过程</p>
                <a href="report_Infilteration.html">查看详细报告</a>
            </div>
            <div class="dataset-card">
                <h3>SQL注入攻击</h3>
                <p>向数据库查询注入恶意SQL代码的攻击</p>
                <a href="report_SQL Injection.html">查看详细报告</a>
            </div>
        </div>
        
        <div style="margin-top: 40px; text-align: center; color: #7f8c8d; font-size: 14px;">
            <p>报告生成时间: """ + pd.Timestamp.now().strftime('%Y-%m-%d %H:%M:%S') + """</p>
            <p>网络流量异常检测系统</p>
        </div>
    </div>
</body>
</html>
"""
    
    return html

def main():
    """主函数"""
    # 创建报告目录
    report_dir = 'reports'
    os.makedirs(report_dir, exist_ok=True)
    
    # 生成索引页面
    index_html = generate_index_html()
    with open(os.path.join(report_dir, 'index.html'), 'w', encoding='utf-8') as f:
        f.write(index_html)
    
    print("✅ 索引页面已生成: reports/index.html")
    
    # 为每个数据集生成详细报告
    success_count = 0
    for file_name, attack_info in ATTACK_MAPPING.items():
        try:
            # 加载分析结果
            results = load_analysis_results(file_name)
            
            # 生成HTML报告
            html_content = generate_html_report(file_name, attack_info, results)
            
            # 保存报告
            base_name = file_name.replace('.csv', '')
            report_file = os.path.join(report_dir, f'report_{base_name}.html')
            with open(report_file, 'w', encoding='utf-8') as f:
                f.write(html_content)
            
            print(f"✅ 报告已生成: {report_file}")
            success_count += 1
            
        except Exception as e:
            print(f"❌ 生成报告失败 {file_name}: {e}")
    
    print(f"\n🎉 报告生成完成!")
    print(f"成功生成: {success_count}/{len(ATTACK_MAPPING)} 份报告")
    print(f"报告目录: {os.path.abspath(report_dir)}")
    print(f"\n请在浏览器中打开: {os.path.abspath(os.path.join(report_dir, 'index.html'))}")

if __name__ == '__main__':
    main()
