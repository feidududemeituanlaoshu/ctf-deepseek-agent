"""Environment & DeepSeek connectivity self-test script."""

import os
import subprocess
import sys
from pathlib import Path


def main():
    print("=== 1. Python & Core Dependencies Check ===")
    print(f"Python: {sys.version.split()[0]}")
    missing = []
    for mod in ["openai", "dotenv", "yaml", "docker", "rich", "backoff", "pyte", "tiktoken", "nyuctf"]:
        try:
            __import__(mod)
            print(f"  [OK] {mod}")
        except ImportError:
            print(f"  [MISSING] {mod}")
            missing.append(mod)

    if missing:
        print(f"\n[!] 请先运行: pip install -e .  (缺少模块: {', '.join(missing)})")
    else:
        from nyuctf_multiagent.backends import MODELS
        ds_models = [m for m in MODELS if "deepseek" in m]
        print(f"  [OK] DeepSeek registered models: {ds_models}")

    print("\n=== 2. Docker Engine & Sandbox Check ===")
    docker_bin = "docker"
    fallback_docker = r"C:\Users\LENOVO\AppData\Local\Programs\DockerDesktop\resources\bin\docker.exe"
    if Path(fallback_docker).exists():
        docker_bin = fallback_docker

    try:
        ver = subprocess.run(
            [docker_bin, "version", "--format", "Client={{.Client.Version}} Server={{.Server.Version}}"],
            capture_output=True,
            text=True,
            check=True,
        )
        print(f"  [OK] Docker Engine: {ver.stdout.strip()}")

        nets = subprocess.run([docker_bin, "network", "ls", "--format", "{{.Name}}"], capture_output=True, text=True)
        has_net = "ctfnet" in nets.stdout.splitlines()
        print(f"  [{'OK' if has_net else 'TODO'}] Docker network 'ctfnet': {'exists' if has_net else 'not created yet (run .\\setup_windows.ps1)'}")

        imgs = subprocess.run([docker_bin, "images", "ctfenv:multiagent", "--format", "{{.Repository}}:{{.Tag}}"], capture_output=True, text=True)
        has_img = "ctfenv:multiagent" in imgs.stdout.splitlines()
        print(f"  [{'OK' if has_img else 'TODO'}] Sandbox image 'ctfenv:multiagent': {'built' if has_img else 'not built yet (run .\\setup_windows.ps1 -BuildImage)'}")
    except Exception as e:
        print(f"  [ERROR] Docker check failed: {e}")

    print("\n=== 3. DeepSeek API Configuration Check ===")
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except ImportError:
        pass

    api_key = os.getenv("DEEPSEEK_API_KEY", "").strip()
    base_url = os.getenv("DEEPSEEK_BASE_URL", "https://api.deepseek.com/v1").strip()
    chat_model = os.getenv("DEEPSEEK_CHAT_MODEL", "deepseek-chat").strip()

    if not api_key or api_key == "your_api_key_here":
        print(f"  [TODO] .env 中尚未配置真实的 DEEPSEEK_API_KEY (当前 BASE_URL={base_url})")
    else:
        print(f"  [OK] DEEPSEEK_API_KEY configured (BASE_URL={base_url}, MODEL={chat_model})")
        if "--ping-api" in sys.argv and "openai" not in missing:
            from openai import OpenAI
            client = OpenAI(api_key=api_key, base_url=base_url, timeout=30)
            resp = client.chat.completions.create(
                model=chat_model,
                messages=[{"role": "user", "content": "Reply with OK only."}],
                max_tokens=10,
            )
            print(f"  [OK] DeepSeek API live response: {resp.choices[0].message.content.strip()}")


if __name__ == "__main__":
    main()
