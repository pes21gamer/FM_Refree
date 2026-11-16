@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo 正在启动「裁判针对某队」网页版，稍等会自动开浏览器…
echo 用完直接关掉这个黑窗口，hook 会自动卸载。
python web_ui.py --port 7860
pause
