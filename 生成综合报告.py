#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
生成综合报告 - 为每个数据集创建详细的攻击类型分析报告
"""

import os
import pandas as pd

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

def generate_comprehensive_report():
    """生成综合报告"""
    report = []
    
    report.append("# CSE-CIC-IDS2018数据集攻击类型分析报告")
    report.append("=" * 80)
    report.append("")
    report.append("## 数据集概述")
    report.append("")
    report.append("CSE-CIC-IDS2018是由加拿大网络安全研究所(CIC)发布的网络入侵检测数据集，")
    report.append("包含7大类、14种具体的网络攻击类型。该数据集基于真实的网络流量生成，")
    report.append("涵盖了从应用层到网络层的多种攻击方式。")
    report.append("")
    report.append("## 攻击类型分类")
    report.append("")
    
    # 按攻击类型分类
    attack_categories = {
        '僵尸网络': ['Bot.csv'],
        '暴力破解': ['Brute Force -Web.csv', 'Brute Force -XSS.csv', 'FTP-BruteForce.csv', 'SSH-Bruteforce.csv'],
        'DDoS攻击': ['DDOS attack-HOIC.csv', 'DDOS attack-LOIC-UDP.csv', 'DDoS attacks-LOIC-HTTP.csv'],
        'DoS攻击': ['DoS attacks-GoldenEye.csv', 'DoS attacks-Hulk.csv', 'DoS attacks-SlowHTTPTest.csv', 'DoS attacks-Slowloris.csv'],
        '其他攻击': ['Infilteration.csv', 'SQL Injection.csv']
    }
    
    for category, files in attack_categories.items():
        report.append(f"### {category}")
        report.append("")
        for file in files:
            if file in ATTACK_MAPPING:
                info = ATTACK_MAPPING[file]
                report.append(f"#### {info['攻击类型']}")
                report.append("")
                report.append(f"**数据集文件**: {file}")
                report.append("")
                report.append(f"**攻击描述**: {info['攻击描述']}")
                report.append("")
                report.append("**攻击特征**:")
                for feature in info['攻击特征']:
                    report.append(f"  - {feature}")
                report.append("")
                report.append("**检测方法**:")
                for method in info['检测方法']:
                    report.append(f"  - {method}")
                report.append("")
    
    report.append("=" * 80)
    report.append("")
    report.append("## 系统检测能力")
    report.append("")
    report.append("本系统采用机器学习技术，能够自动识别上述所有攻击类型：")
    report.append("")
    report.append("1. **二分类检测**: 区分正常流量和异常流量")
    report.append("2. **攻击分类**: 识别具体的攻击类型")
    report.append("3. **攻击来源分析**: 追踪攻击源IP、目标端口、协议分布")
    report.append("4. **可视化展示**: 提供直观的图表展示攻击特征")
    report.append("")
    report.append("## 使用建议")
    report.append("")
    report.append("1. 根据网络环境选择相应的数据集进行模型训练")
    report.append("2. 定期更新模型以适应新的攻击模式")
    report.append("3. 结合多种检测方法提高检测准确率")
    report.append("4. 及时响应检测到的异常流量")
    report.append("")
    
    return "\n".join(report)

def main():
    """主函数"""
    # 生成综合报告
    report_content = generate_comprehensive_report()
    
    # 保存报告
    output_file = 'd:\\2025-python\\异常流量检测\\数据集攻击类型分析报告.md'
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write(report_content)
    
    print(f"综合报告已生成: {output_file}")
    print("\n报告包含以下内容:")
    print("- 14个数据集的详细攻击类型说明")
    print("- 每种攻击的特征描述")
    print("- 推荐的检测方法")
    print("- 系统检测能力概述")

if __name__ == '__main__':
    main()
