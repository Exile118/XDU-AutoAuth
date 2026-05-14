<!--
 * @Author: Yuxiang Wei
 * @Date: 2026-05-14 17:58:24
 * @LastEditTime: 2026-05-14 17:59:33
-->
# XIDIAN-WiFi

西安电子科技大学校园网 macOS 自动联网工具。

macOS 连接校园 Wi-Fi 后有时无故断网，重连时 captive portal 认证页面弹出慢、甚至不弹出，
手动打开浏览器输账号密码很烦。这个脚本一键搞定，无需任何手动操作。

## 使用

```bash
# 1. 安装 uv（如已安装跳过）
brew install uv

# 2. 安装依赖
uv sync

# 3. 保存校园网账号到 Keychain（只需一次）
uv run python srun_login.py save-keychain

# 4. 运行（每次断网后执行一次即可）
bash auto_campus_net.sh
```

如需修改校园网 SSID，设置环境变量：

```bash
CAMPUS_SSID="你的WiFi名" bash auto_campus_net.sh
```

## License

MIT
