#!/usr/bin/env python3
"""
XILLEN Persistence Tool - Инструменты персистентности
Author: @Bengamin_Button
Team: @XillenAdapter
"""

import os
import sys
import time
import subprocess
import platform
import json
from pathlib import Path

class PersistenceTool:
    def __init__(self):
        self.persistence_methods = []
        self.detection_results = {}
        
    def check_windows_persistence(self):
        """Проверка методов персистентности Windows"""
        print("[+] Checking Windows persistence methods...")
        
        if platform.system() != "Windows":
            print("    [-] Not a Windows system")
            return
            
        # Проверка реестра автозапуска
        self.check_registry_persistence()
        
        # Проверка папки автозапуска
        self.check_startup_folder()
        
        # Проверка служб
        self.check_services_persistence()
        
        # Проверка задач
        self.check_scheduled_tasks()
        
    def check_registry_persistence(self):
        """Проверка реестра автозапуска"""
        print("    [+] Checking registry persistence...")
        
        registry_keys = [
            r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",
            r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunOnce",
            r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run",
            r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnce"
        ]
        
        for key in registry_keys:
            try:
                result = subprocess.run(["reg", "query", key], 
                                      capture_output=True, text=True, timeout=10)
                if result.returncode == 0 and result.stdout.strip():
                    self.persistence_methods.append({
                        "type": "Registry",
                        "key": key,
                        "description": "Registry autorun entry",
                        "severity": "HIGH"
                    })
                    print(f"      [+] Found registry entry: {key}")
            except Exception as e:
                print(f"      [-] Error checking {key}: {e}")
                
    def check_startup_folder(self):
        """Проверка папки автозапуска"""
        print("    [+] Checking startup folder...")
        
        startup_paths = [
            os.path.expanduser("~\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
            os.path.expanduser("~\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup")
        ]
        
        for path in startup_paths:
            if os.path.exists(path):
                files = os.listdir(path)
                if files:
                    self.persistence_methods.append({
                        "type": "Startup Folder",
                        "path": path,
                        "description": f"Startup folder contains {len(files)} files",
                        "severity": "MEDIUM"
                    })
                    print(f"      [+] Found startup files in: {path}")
                    
    def check_services_persistence(self):
        """Проверка служб"""
        print("    [+] Checking services...")
        
        try:
            result = subprocess.run(["sc", "query", "type=", "service"], 
                                  capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                services = result.stdout.split('\n')
                suspicious_services = [s for s in services if any(x in s.lower() for x in ['suspicious', 'unknown', 'custom'])]
                if suspicious_services:
                    self.persistence_methods.append({
                        "type": "Services",
                        "description": f"Found {len(suspicious_services)} suspicious services",
                        "severity": "HIGH"
                    })
                    print(f"      [+] Found suspicious services")
        except Exception as e:
            print(f"      [-] Error checking services: {e}")
            
    def check_scheduled_tasks(self):
        """Проверка запланированных задач"""
        print("    [+] Checking scheduled tasks...")
        
        try:
            result = subprocess.run(["schtasks", "/query", "/fo", "csv"], 
                                  capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                tasks = result.stdout.split('\n')
                if len(tasks) > 1:  # Есть задачи
                    self.persistence_methods.append({
                        "type": "Scheduled Tasks",
                        "description": f"Found {len(tasks)-1} scheduled tasks",
                        "severity": "MEDIUM"
                    })
                    print(f"      [+] Found scheduled tasks")
        except Exception as e:
            print(f"      [-] Error checking scheduled tasks: {e}")
            
    def check_linux_persistence(self):
        """Проверка методов персистентности Linux"""
        print("[+] Checking Linux persistence methods...")
        
        if platform.system() == "Windows":
            print("    [-] Not a Linux system")
            return
            
        # Проверка crontab
        self.check_crontab_persistence()
        
        # Проверка systemd
        self.check_systemd_persistence()
        
        # Проверка профилей
        self.check_profile_persistence()
        
    def check_crontab_persistence(self):
        """Проверка crontab"""
        print("    [+] Checking crontab...")
        
        try:
            result = subprocess.run(["crontab", "-l"], 
                                  capture_output=True, text=True, timeout=10)
            if result.returncode == 0 and result.stdout.strip():
                self.persistence_methods.append({
                    "type": "Crontab",
                    "description": "Crontab contains entries",
                    "severity": "HIGH"
                })
                print(f"      [+] Found crontab entries")
        except Exception as e:
            print(f"      [-] Error checking crontab: {e}")
            
    def check_systemd_persistence(self):
        """Проверка systemd"""
        print("    [+] Checking systemd...")
        
        try:
            result = subprocess.run(["systemctl", "list-unit-files", "--type=service"], 
                                  capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                services = result.stdout.split('\n')
                enabled_services = [s for s in services if 'enabled' in s]
                if len(enabled_services) > 10:  # Много служб
                    self.persistence_methods.append({
                        "type": "Systemd",
                        "description": f"Found {len(enabled_services)} enabled services",
                        "severity": "MEDIUM"
                    })
                    print(f"      [+] Found enabled services")
        except Exception as e:
            print(f"      [-] Error checking systemd: {e}")
            
    def check_profile_persistence(self):
        """Проверка профилей"""
        print("    [+] Checking profile files...")
        
        profile_files = [
            os.path.expanduser("~/.bashrc"),
            os.path.expanduser("~/.bash_profile"),
            os.path.expanduser("~/.profile"),
            os.path.expanduser("~/.zshrc")
        ]
        
        for profile in profile_files:
            if os.path.exists(profile):
                try:
                    with open(profile, 'r') as f:
                        content = f.read()
                        if len(content) > 100:  # Большой файл
                            self.persistence_methods.append({
                                "type": "Profile",
                                "file": profile,
                                "description": "Profile file contains custom content",
                                "severity": "LOW"
                            })
                            print(f"      [+] Found custom profile: {profile}")
                except Exception as e:
                    print(f"      [-] Error reading {profile}: {e}")
                    
    def generate_persistence_report(self):
        """Генерация отчета о персистентности"""
        print("\n===============================================")
        print("    Persistence Analysis Report")
        print("===============================================")
        
        print(f"Persistence methods found: {len(self.persistence_methods)}")
        
        if self.persistence_methods:
            print("\nPersistence methods:")
            for i, method in enumerate(self.persistence_methods, 1):
                print(f"{i}. {method['type'].upper()}")
                print(f"   Description: {method['description']}")
                print(f"   Severity: {method['severity']}")
                if 'key' in method:
                    print(f"   Key: {method['key']}")
                if 'path' in method:
                    print(f"   Path: {method['path']}")
                if 'file' in method:
                    print(f"   File: {method['file']}")
                print()
                
        # Сохранение отчета
        self.save_report()
        
    def save_report(self):
        """Сохранение отчета в файл"""
        report_file = "persistence_report.json"
        
        report_data = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "author": "@Bengamin_Button",
            "team": "@XillenAdapter",
            "platform": platform.system(),
            "persistence_methods": self.persistence_methods,
            "summary": {
                "total_methods": len(self.persistence_methods),
                "high_severity": len([m for m in self.persistence_methods if m['severity'] == 'HIGH']),
                "medium_severity": len([m for m in self.persistence_methods if m['severity'] == 'MEDIUM']),
                "low_severity": len([m for m in self.persistence_methods if m['severity'] == 'LOW'])
            }
        }
        
        try:
            with open(report_file, 'w') as f:
                json.dump(report_data, f, indent=2)
            print(f"[+] Report saved to: {report_file}")
        except Exception as e:
            print(f"[-] Error saving report: {e}")
            
    def run_analysis(self):
        """Запуск полного анализа"""
        print("===============================================")
        print("    XILLEN Persistence Tool")
        print("    Анализ методов персистентности")
        print("===============================================")
        print("Author: @Bengamin_Button")
        print("Team: @XillenAdapter")
        print()
        
        if platform.system() == "Windows":
            self.check_windows_persistence()
        else:
            self.check_linux_persistence()
            
        print()
        self.generate_persistence_report()

def main():
    """Основная функция"""
    tool = PersistenceTool()
    tool.run_analysis()

if __name__ == "__main__":
    main()
