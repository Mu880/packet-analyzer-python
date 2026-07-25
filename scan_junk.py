"""
C盘垃圾文件扫描器
扫描常见的垃圾文件位置，统计可清理空间
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path
from collections import defaultdict

# 获取当前用户名
USERNAME = os.environ.get("USERNAME", os.environ.get("USER", ""))

# 定义扫描目标 (描述, 路径, 是否建议全部清理)
SCAN_TARGETS = [
    # === 系统临时文件 ===
    ("Windows 临时文件", f"C:\\Windows\\Temp", True),
    ("用户临时文件", f"C:\\Users\\{USERNAME}\\AppData\\Local\\Temp", True),
    ("Prefetch 预读取缓存", f"C:\\Windows\\Prefetch", True),

    # === Windows 更新缓存 ===
    ("Windows Update 下载缓存", f"C:\\Windows\\SoftwareDistribution\\Download", True),
    ("Delivery Optimization 缓存", f"C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization", True),

    # === 回收站 ===
    ("回收站", f"C:\\$Recycle.Bin", False),

    # === 浏览器缓存 ===
    ("Chrome 缓存", f"C:\\Users\\{USERNAME}\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cache", True),
    ("Edge 缓存", f"C:\\Users\\{USERNAME}\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Cache", True),
    ("Firefox 缓存", f"C:\\Users\\{USERNAME}\\AppData\\Local\\Mozilla\\Firefox\\Profiles", False),

    # === 系统日志 ===
    ("Windows 日志", f"C:\\Windows\\Logs", False),
    ("Windows CBS 日志", f"C:\\Windows\\Logs\\CBS", True),

    # === 错误报告 ===
    ("Windows 错误报告 (WER)", f"C:\\ProgramData\\Microsoft\\Windows\\WER", False),

    # === 缩略图缓存 ===
    ("缩略图缓存", f"C:\\Users\\{USERNAME}\\AppData\\Local\\Microsoft\\Windows\\Explorer", False),

    # === 其他 ===
    ("Windows.old 旧系统备份", f"C:\\Windows.old", False),
    ("NVIDIA 安装缓存", f"C:\\ProgramData\\NVIDIA Corporation\\Downloader", True),
    ("AMD 安装缓存", f"C:\\AMD", True),
    ("Intel 安装缓存", f"C:\\Intel", True),

    # === 用户临时数据 ===
    ("Recent 最近文件", f"C:\\Users\\{USERNAME}\\AppData\\Roaming\\Microsoft\\Windows\\Recent", True),
    ("%TEMP% 环境变量", os.environ.get("TEMP", ""), True),
]

# 清理建议摘要
CLEANUP_ADVICE = {
    "Windows 临时文件": "可以全部删除，系统会重建需要的文件",
    "用户临时文件": "可以全部删除，正在使用的文件系统会保护",
    "Prefetch 预读取缓存": "可以全部删除，下次启动应用时自动重建",
    "Windows Update 下载缓存": "可以删除，但之后无法卸载已安装的更新",
    "Delivery Optimization 缓存": "可以全部删除，这是 Windows 更新分发缓存",
    "Chrome 缓存": "可以全部删除，浏览器会自动重建",
    "Edge 缓存": "可以全部删除，浏览器会自动重建",
    "Firefox 缓存": "可以按需清理单个 profile 的 cache 目录",
    "Windows 日志": "可以删除较旧的 .log 文件，保留最近的",
    "Windows CBS 日志": "可以删除，这是组件服务日志",
    "Windows 错误报告 (WER)": "可以删除，这是已发送的错误报告存档",
    "缩略图缓存": "可以删除，系统会自动重建缩略图",
    "Windows.old 旧系统备份": "如果不需要回滚到旧版本，可以删除（释放大量空间）",
    "NVIDIA 安装缓存": "可以删除，这是显卡驱动安装包缓存",
    "AMD 安装缓存": "可以删除，这是显卡驱动安装包缓存",
    "Intel 安装缓存": "可以删除，这是驱动安装包缓存",
    "回收站": "确认无重要文件后可以清空",
    "Recent 最近文件": "可以全部删除，只影响资源管理器的最近文件列表",
    "%TEMP% 环境变量": "可以全部删除，同用户临时文件",
}


def get_size_fmt(size_bytes: int) -> str:
    """格式化文件大小"""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size_bytes < 1024:
            return f"{size_bytes:.2f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.2f} PB"


def get_dir_size(path: str) -> tuple[int, int]:
    """
    递归计算目录大小
    返回 (总大小, 文件数)
    """
    total_size = 0
    file_count = 0
    try:
        for root, dirs, files in os.walk(path, onerror=lambda e: None):
            for f in files:
                try:
                    fp = os.path.join(root, f)
                    total_size += os.path.getsize(fp)
                    file_count += 1
                except (OSError, PermissionError):
                    pass
    except PermissionError:
        pass
    except OSError:
        pass
    return total_size, file_count


def get_recycle_bin_size() -> tuple[int, int]:
    """通过 PowerShell 获取回收站大小（更准确）"""
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "(Get-ChildItem -Path 'C:\\$Recycle.Bin' -Recurse -Force -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum"],
            capture_output=True, text=True, timeout=15
        )
        if result.stdout.strip():
            size = int(result.stdout.strip())
            return size, 0
    except Exception:
        pass
    return 0, 0


def get_top_files(path: str, top_n: int = 5) -> list[tuple[str, int]]:
    """获取目录中最大的 N 个文件"""
    files = []
    try:
        for root, dirs, filenames in os.walk(path, onerror=lambda e: None):
            for f in filenames:
                try:
                    fp = os.path.join(root, f)
                    files.append((fp, os.path.getsize(fp)))
                except (OSError, PermissionError):
                    pass
    except (PermissionError, OSError):
        pass
    files.sort(key=lambda x: x[1], reverse=True)
    return files[:top_n]


def scan():
    print("=" * 70)
    print("  C盘垃圾文件扫描器")
    print("=" * 70)