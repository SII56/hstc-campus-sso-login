# 更新日志

## v1.1.1 · 2026-12-19

- 修复 Windows 版读取 HTTP 状态码时与 `-Pc` 开关重名导致的类型转换错误。
- 修复菜单把设备类型当作学号传入的问题。未配置账号时，登录和重连都会先询问学号，再询问密码。
- 移除已停用的 Windows 门户诊断脚本，更新命令示例和配置模板。旧版用户用 ZIP 升级时请解压到新目录，避免保留旧文件。
- 增加 PowerShell 离线回归测试，覆盖 HTTP 200、204、设备选项和账号提示顺序。

[下载 v1.1.1 ZIP](https://github.com/SII56/hstc-campus-sso-login/archive/refs/tags/v1.1.1.zip) · [使用说明](https://github.com/SII56/hstc-campus-sso-login#快速开始)

## v1.1.0 · 2026-12-19

本仓库的首个打包版本。已有 Git 工作副本的用户可以在项目目录运行 `git pull --ff-only`。首次使用请参阅 [快速开始](https://github.com/SII56/hstc-campus-sso-login#快速开始)。

### 登录与重连

- 先使用配置的端口，默认 HTTP 801 和 HTTPS 802。授权失败后再检查页面及其引用的同源配置，避免重复请求。
- 解绑和登录后从 500 毫秒开始检查网络，最多检查三次。超时不会被判为注销成功。
- Windows 仅在需要账号密码登录时提示输入密码。短信登录使用 `-Sms -Mobile 手机号`。

### 日志与诊断

- 默认显示带时间戳的英文进度、HTTP 状态和认证结果。使用 `--debug` 或 `-Debug` 查看重试、等待和请求耗时。
- 可选的 Python 3 工具 `login-report.py` 支持离线分析最近一次登录和 `--stats` 历史统计。`portal-check.py` 可在连接校园网且未认证时检查入口页面。
- 增加脱敏测试样本，使用 `python3 -B -m unittest discover -s tests` 运行离线测试。

### 使用提示

- 配置文件会明文保存密码。请勿上传配置、日志或认证页面。
- 注销结果只确认当前设备已回到校园网认证页，浏览器的统一认证会话可能仍然有效。
- Bash 已通过离线测试。Windows PowerShell 版本尚未实机验证。
