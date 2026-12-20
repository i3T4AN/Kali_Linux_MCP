#!/usr/bin/env python3
# i3T4AN (Ethan Blair)
# Project: Kali_Linux_MCP
# File: Kali_Linux_Server.py
# First tracked: 2025-09-18

import argparse
import json
import logging
import os
import subprocess
import sys
import traceback
import threading
from typing import Dict, Any
from flask import Flask, request, jsonify

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s", handlers=[logging.StreamHandler(sys.stdout)])
logger = logging.getLogger(__name__)

API_PORT = int(os.environ.get("API_PORT", 5000))
DEBUG_MODE = os.environ.get("DEBUG_MODE", "0").lower() in ("1", "true", "yes", "y")
COMMAND_TIMEOUT = 180

app = Flask(__name__)

class CommandExecutor:
    def __init__(self, command: str, timeout: int = COMMAND_TIMEOUT):
        self.command = command
        self.timeout = timeout
        self.process = None
        self.stdout_data = ""
        self.stderr_data = ""
        self.stdout_thread = None
        self.stderr_thread = None
        self.return_code = None
        self.timed_out = False
    
    def _read_stdout(self):
        for line in iter(self.process.stdout.readline, ''):
            self.stdout_data += line
    
    def _read_stderr(self):
        for line in iter(self.process.stderr.readline, ''):
            self.stderr_data += line
    
    def execute(self) -> Dict[str, Any]:
        logger.info(f"Executing command: {self.command}")
        try:
            self.process = subprocess.Popen(self.command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
            self.stdout_thread = threading.Thread(target=self._read_stdout)
            self.stderr_thread = threading.Thread(target=self._read_stderr)
            self.stdout_thread.daemon = True
            self.stderr_thread.daemon = True
            self.stdout_thread.start()
            self.stderr_thread.start()
            try:
                self.return_code = self.process.wait(timeout=self.timeout)
                self.stdout_thread.join()
                self.stderr_thread.join()
            except subprocess.TimeoutExpired:
                self.timed_out = True
                logger.warning(f"Command timed out after {self.timeout} seconds. Terminating process.")
                self.process.terminate()
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    logger.warning("Process not responding to termination. Killing.")
                    self.process.kill()
                self.return_code = -1
            success = True if self.timed_out and (self.stdout_data or self.stderr_data) else (self.return_code == 0)
            return {"stdout": self.stdout_data, "stderr": self.stderr_data, "return_code": self.return_code, "success": success, "timed_out": self.timed_out, "partial_results": self.timed_out and (self.stdout_data or self.stderr_data)}
        except Exception as e:
            logger.error(f"Error executing command: {str(e)}")
            logger.error(traceback.format_exc())
            return {"stdout": self.stdout_data, "stderr": f"Error executing command: {str(e)}\n{self.stderr_data}", "return_code": -1, "success": False, "timed_out": False, "partial_results": bool(self.stdout_data or self.stderr_data)}

def execute_command(command: str) -> Dict[str, Any]:
    executor = CommandExecutor(command)
    return executor.execute()

@app.route("/api/command", methods=["POST"])
def generic_command():
    try:
        params = request.json
        command = params.get("command", "")
        if not command:
            logger.warning("Command endpoint called without command parameter")
            return jsonify({"error": "Command parameter is required"}), 400
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"Error in command endpoint: {str(e)}")
        logger.error(traceback.format_exc())
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@app.route("/api/tools/nmap", methods=["POST"])
def nmap():
    try:
        params = request.json
        target = params.get("target", "")
        scan_type = params.get("scan_type", "-sCV")
        ports = params.get("ports", "")
        additional_args = params.get("additional_args", "-T4 -Pn")
        if not target:
            logger.warning("Nmap called without target parameter")
            return jsonify({"error": "Target parameter is required"}), 400        
        command = f"nmap {scan_type}"
        if ports:
            command += f" -p {ports}"
        if additional_args:
            command += f" {additional_args}"
        command += f" {target}"
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"Error in nmap endpoint: {str(e)}")
        logger.error(traceback.format_exc())
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@app.route("/api/tools/gobuster", methods=["POST"])
def gobuster():
    try:
        params = request.json
        url = params.get("url", "")
        mode = params.get("mode", "dir")
        wordlist = params.get("wordlist", "/usr/share/wordlists/dirb/common.txt")
        additional_args = params.get("additional_args", "")
        if not url:
            logger.warning("Gobuster called without URL parameter")
            return jsonify({"error": "URL parameter is required"}), 400
        if mode not in ["dir", "dns", "fuzz", "vhost"]:
            logger.warning(f"Invalid gobuster mode: {mode}")
            return jsonify({"error": f"Invalid mode: {mode}. Must be one of: dir, dns, fuzz, vhost"}), 400
        command = f"gobuster {mode} -u {url} -w {wordlist}"
        if additional_args:
            command += f" {additional_args}"
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"Error in gobuster endpoint: {str(e)}")
        logger.error(traceback.format_exc())
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@app.route("/api/tools/dirb", methods=["POST"])
def dirb():
    try:
        params = request.json
        url = params.get("url", "")
        wordlist = params.get("wordlist", "/usr/share/wordlists/dirb/common.txt")
        additional_args = params.get("additional_args", "")
        if not url:
            logger.warning("Dirb called without URL parameter")
            return jsonify({"error": "URL parameter is required"}), 400
        command = f"dirb {url} {wordlist}"
        if additional_args:
            command += f" {additional_args}"
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"Error in dirb endpoint: {str(e)}")
        logger.error(traceback.format_exc())
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@app.route("/api/tools/nikto", methods=["POST"])
def nikto():
    try:
        params = request.json
        target = params.get("target", "")
        additional_args = params.get("additional_args", "")
        if not target:
            logger.warning("Nikto called without target parameter")
            return jsonify({"error": "Target parameter is required"}), 400
        command = f"nikto -h {target}"
        if additional_args:
            command += f" {additional_args}"
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"Error in nikto endpoint: {str(e)}")
        logger.error(traceback.format_exc())
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@app.route("/api/tools/sqlmap", methods=["POST"])
def sqlmap():
    try:
        params = request.json
        url = params.get("url", "")
        data = params.get("data", "")
        additional_args = params.get("additional_args", "")
        if not url:
            logger.warning("SQLMap called without URL parameter")
            return jsonify({"error": "URL parameter is required"}), 400
        command = f"sqlmap -u {url} --batch"
        if data:
            command += f" --data=\"{data}\""
        if additional_args:
            command += f" {additional_args}"
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"Error in sqlmap endpoint: {str(e)}")
        logger.error(traceback.format_exc())
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@app.route("/api/tools/metasploit", methods=["POST"])
def metasploit():
    try:
        params = request.json
        module = params.get("module", "")
        options = params.get("options", {})
        if not module:
            logger.warning("Metasploit called without module parameter")
            return jsonify({"error": "Module parameter is required"}), 400
        options_str = ""
        for key, value in options.items():
            options_str += f" {key}={value}"
        resource_content = f"use {module}\n"
        for key, value in options.items():
            resource_content += f"set {key} {value}\n"
        resource_content += "exploit\n"
        resource_file = "/tmp/mcp_msf_resource.rc"
        with open(resource_file, "w") as f:
            f.write(resource_content)
        command = f"msfconsole -q -r {resource_file}"
        result = execute_command(command)
        try:
            os.remove(resource_file)
        except Exception as e:
            logger.warning(f"Error removing temporary resource file: {str(e)}")
        return jsonify(result)
    except Exception as e:
        logger.error(f"Error in metasploit endpoint: {str(e)}")
        logger.error(traceback.format_exc())
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@app.route("/api/tools/hydra", methods=["POST"])
def hydra():
    try:
        params = request.json
        target = params.get("target", "")
        service = params.get("service", "")
        username = params.get("username", "")
        username_file = params.get("username_file", "")
        password = params.get("password", "")
        password_file = params.get("password_file", "")
        additional_args = params.get("additional_args", "")
        if not target or not service:
            logger.warning("Hydra called without target or service parameter")
            return jsonify({"error": "Target and service parameters are required"}), 400
        if not (username or username_file) or not (password or password_file):
            logger.warning("Hydra called without username/password parameters")
            return jsonify({"error": "Username/username_file and password/password_file are required"}), 400
        command = f"hydra -t 4"
        if username:
            command += f" -l {username}"
        elif username_file:
            command += f" -L {username_file}"
        if password:
            command += f" -p {password}"
        elif password_file:
            command += f" -P {password_file}"
        if additional_args:
            command += f" {additional_args}"
        command += f" {target} {service}"
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"Error in hydra endpoint: {str(e)}")
        logger.error(traceback.format_exc())
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@app.route("/api/tools/john", methods=["POST"])
def john():
    try:
        params = request.json
        hash_file = params.get("hash_file", "")
        wordlist = params.get("wordlist", "/usr/share/wordlists/rockyou.txt")
        format_type = params.get("format", "")
        additional_args = params.get("additional_args", "")
        if not hash_file:
            logger.warning("John called without hash_file parameter")
            return jsonify({"error": "Hash file parameter is required"}), 400
        command = f"john"
        if format_type:
            command += f" --format={format_type}"
        if wordlist:
            command += f" --wordlist={wordlist}"
        if additional_args:
            command += f" {additional_args}"
        command += f" {hash_file}"
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"Error in john endpoint: {str(e)}")
        logger.error(traceback.format_exc())
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@app.route("/api/tools/wpscan", methods=["POST"])
def wpscan():
    try:
        params = request.json
        url = params.get("url", "")
        additional_args = params.get("additional_args", "")
        if not url:
            logger.warning("WPScan called without URL parameter")
            return jsonify({"error": "URL parameter is required"}), 400
        command = f"wpscan --url {url}"
        if additional_args:
            command += f" {additional_args}"
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"Error in wpscan endpoint: {str(e)}")
        logger.error(traceback.format_exc())
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@app.route("/api/tools/enum4linux", methods=["POST"])
def enum4linux():
    try:
        params = request.json
        target = params.get("target", "")
        additional_args = params.get("additional_args", "-a")
        if not target:
            logger.warning("Enum4linux called without target parameter")
            return jsonify({"error": "Target parameter is required"}), 400
        command = f"enum4linux {additional_args} {target}"
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"Error in enum4linux endpoint: {str(e)}")
        logger.error(traceback.format_exc())
        return jsonify({"error": f"Server error: {str(e)}"}), 500

@app.route("/health", methods=["GET"])
def health_check():
    essential_tools = ["nmap", "gobuster", "dirb", "nikto"]
    tools_status = {}
    for tool in essential_tools:
        try:
            result = execute_command(f"which {tool}")
            tools_status[tool] = result["success"]
        except:
            tools_status[tool] = False
    all_essential_tools_available = all(tools_status.values())
    return jsonify({"status": "healthy", "message": "Kali Linux Tools API Server is running", "tools_status": tools_status, "all_essential_tools_available": all_essential_tools_available})

@app.route("/mcp/capabilities", methods=["GET"])
def get_capabilities():
    pass

@app.route("/mcp/tools/kali_tools/<tool_name>", methods=["POST"])
def execute_tool(tool_name):
    pass

def parse_args():
    parser = argparse.ArgumentParser(description="Run the Kali Linux API Server")
    parser.add_argument("--debug", action="store_true", help="Enable debug mode")
    parser.add_argument("--port", type=int, default=API_PORT, help=f"Port for the API server (default: {API_PORT})")
    return parser.parse_args()

if __name__ == "__main__":
    args = parse_args()
    if args.debug:
        DEBUG_MODE = True
        os.environ["DEBUG_MODE"] = "1"
        logger.setLevel(logging.DEBUG)
    if args.port != API_PORT:
        API_PORT = args.port
    logger.info(f"Starting Kali Linux Tools API Server on port {API_PORT}")
    app.run(host="0.0.0.0", port=API_PORT, debug=DEBUG_MODE)
