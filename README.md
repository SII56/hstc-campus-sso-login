# hstc-campus-sso-login

韩师校园网无头登录。没有浏览器、没有桌面客户端也能认证上网。

## 快速开始

连接韩师校园网后，[下载 v1.1.1 ZIP](https://github.com/SII56/hstc-campus-sso-login/archive/refs/tags/v1.1.1.zip) 并解压。首次使用可以直接打开菜单，无需创建密码配置文件。

- **Windows** 在解压目录中打开 PowerShell，运行 `.\campus-sso-login.cmd -Menu`。请将 `.cmd` 和 `.ps1` 保存在同一目录。
- **macOS / Linux** 在解压目录中打开终端，运行 `chmod +x campus-sso-login.sh`，再运行 `./campus-sso-login.sh --menu`。需要 Bash、curl、OpenSSL 和 base64。

[查看更新日志](CHANGELOG.md) · [Windows 用法](#windows) · [Linux / macOS 用法](#linux--macos)

也可以用 Git 获取最新代码。

```bash
git clone https://github.com/SII56/hstc-campus-sso-login.git
cd hstc-campus-sso-login
```

## Windows

在 PowerShell 中打开项目目录，运行：

```
.\campus-sso-login.cmd
```

不带参数就是登录（已在线会跳过）。想要菜单就加 `-Menu`：

```
.\campus-sso-login.cmd -Menu             # 菜单
.\campus-sso-login.cmd -Check            # 只看在不在线
.\campus-sso-login.cmd -Sms -Mobile 138xxxxxxxx  # 短信登录（验证码发到手机）
.\campus-sso-login.cmd -Init             # 生成 campus.conf.ps1
.\campus-sso-login.cmd -DryRun           # 走完整条链路，但不提交密码
.\campus-sso-login.cmd -Logout           # 注销
.\campus-sso-login.cmd -Force            # 忽略在线状态，强制认证
.\campus-sso-login.cmd -Help             # 列出全部选项
```

未保存账号时，账号登录会依次提示输入学号和密码。

> 直接调 `.ps1` 的话会被执行策略拦住，需要自己加参数：
> `powershell -ExecutionPolicy Bypass -File .\campus-sso-login.ps1`

需要 Windows 10 1803 以上（要用系统自带的 `curl.exe`）和 PowerShell 5.1 以上。


## Linux / macOS

直接运行：

```bash
./campus-sso-login.sh
```

会提示输入学号和密码（密码不回显）。其它参数：
```bash
# 菜单
./campus-sso-login.sh --menu
# 只看在不在线
./campus-sso-login.sh --check
./campus-sso-login.sh --sms 138xxxxxxxx   # 短信登录（验证码会发到你手机）
# 生成配置文件（明文保存密码）
./campus-sso-login.sh --init
# 检查认证流程，不提交密码
./campus-sso-login.sh --dry-run
# 注销
./campus-sso-login.sh --logout
# 忽略在线状态，强制认证
./campus-sso-login.sh --force
```

## 账号密码

一条命令生成（会提示输入学号和密码，密码不回显）：

```bash
./campus-sso-login.sh --init
```

写入 `campus.conf` 并自动设成 `600` 权限；已存在时需要手动确认。
Windows 上是 `campus-sso-login.cmd -Init`，写入 `campus.conf.ps1`。

也可以手动改：

```bash
cp campus.conf.example campus.conf
chmod 600 campus.conf
vi campus.conf
```

不写也行，会在终端里提示输入。

> 只有 CAS 真的要你填登录表单时才会问密码。如果 CAS 已经认得这台机器（IP 级 SSO），
> 它会直接发 ticket，全程不需要密码。

建议使用交互式输入。Bash 的账号密码登录将加密后的密码通过标准输入传给 curl。请勿将密码直接写在命令行里。

`--init` 和 `-Init` 会将密码**明文保存**到配置文件。Bash 创建的文件权限为 `600`。两种配置文件都已加入 `.gitignore`，请勿分享或上传。

## 端口回退与注销状态

登录优先尝试配置的端口（默认 HTTP 801、HTTPS 802）。取不到授权链接时才读取认证页面。若页面内缺少端口配置，并且学校 HTTPS 入口页引用了同目录的 `a41.js`，脚本会从该文件读取缺失的数字端口，不执行 JavaScript。已尝试的地址会跳过，最后保留 HTTP 80 回退。

`Signed out.` 表示当前设备重新看到了校园网认证页。详细输出和离线报告会注明是否请求了 CAS 注销。脚本无法确认浏览器内的统一认证会话是否已结束。

## 输出与排障

默认使用详细模式，显示带时间戳的英文进度、结果和标有 `[info]` 的 HTTP 状态、票据等信息。开发模式额外显示 `[debug]` 等待、重试、端口回退和请求耗时。

| 平台 | 详细模式（默认） | 开发模式 |
|---|---|---|
| Linux / macOS | `./campus-sso-login.sh --menu` | `./campus-sso-login.sh --menu --debug` |
| Windows | `campus-sso-login.cmd -Menu` | `campus-sso-login.cmd -Menu -Debug` |

直接登录时去掉菜单参数即可。两种模式都把诊断信息写入本地日志，历史统计不要求开启开发模式。开发模式中，`[timing] probe 51ms 0` 表示联网检查耗时 51 毫秒，最后一项是 curl 退出码。

运行 `python3 login-report.py` 可离线分析最近一次登录，默认读取 Bash 日志。也可用 `python3 login-report.py 文件名` 分析保存的终端输出。报告按时间戳统计各阶段和整个重连过程，包含等待、脚本开销和用户输入时间。相隔不超过两秒的前一次注销会单独列出。旧日志保留秒级精度。

### 历史统计

```bash
python3 login-report.py --stats            # 最近 20 次登录尝试
python3 login-report.py --stats --last 50  # 最近 50 次
```

统计只读取本地日志。每次从 `Contacting the campus portal...` 开始计数。耗时表只统计确认联网的登录，按时间精度和等待方式分组。N 是样本数，Mean、Median、Min 和 Max 分别表示平均值、中位数、最短和最长耗时。已在线、失败、演练和未完成的尝试单独计数。

首次检查成功率只统计有自适应等待记录且结果可判定的阶段。注销只统计紧接着登录的成功注销，未进入 CAS 注销的记录不计入该阶段。没有样本时显示 `no data`。默认日志在临时目录内，系统清理后历史记录可能丢失。

Bash 在有 Perl 和 Time::HiRes 时使用毫秒时间戳，否则回退到秒。每次 curl 调用的耗时包含进程启动开销。一次调用可能包含多次重定向。报告中的等待时间只统计计划休眠，不包含探测请求本身的耗时。

解绑和登录后，脚本依次等待 500、750、1000 毫秒再检查网络。CAS 注销后的间隔为 500、1000、1500 毫秒。每次探测最多 3 秒，一旦确认目标状态就停止。HTTP 204 表示联网，出现带客户端 IP 和 MAC 参数的校园网认证页才确认注销。超时或无关页面无法确认注销，菜单重连会在注销未确认时停止。

现场文件和旧日志可能包含账号或会话信息，分享前请先脱敏。


日志：`/tmp/campus-sso-login.log`（Windows 是 `%TEMP%\campus-sso-login.log`）

现场文件：`/tmp/campus-sso/`（Windows 是 `%TEMP%\campus-sso\`）

| 文件 | 看什么 |
|---|---|
| `cas-login.html` | CAS 返回的页面，确认有没有 `execution` |
| `post.html` | 提交密码后 CAS 的回复，密码错会写在这里 |

## 注意

- 请在执行前确保使用了韩师校园网的两个默认DNS解析，否则会出各种问题
- `campus.conf` 里是明文密码，权限设成 `600`，别提交到仓库。
- 脚本只做登录/注销，不改任何网络配置。

## License

CC0-1.0，见 [LICENSE](LICENSE)。
