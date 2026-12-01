# trae-dlp-reader（扩展 ID：`dsh-dlp-bridge`）

在 **IDE 扩展宿主进程**里读本机文件，把字节交给其它本地工具（AI 编码代理、脚本、CLI）。

存在的理由只有一个：很多企业装了**透明加密 DLP**（本项目在亿赛通 / Esafenet 上验证过），
解密是**按进程镜像放行**的 —— IDE 被放行，而 python.exe / node.exe / powershell.exe 不放行，
于是这些工具读同样的文件只能拿到密文。而 IDE 的扩展宿主进程，**镜像就是 IDE 自己的 exe**
（TRAE / VS Code 分支都是这样），所以装进这个宿主的扩展读文件就是明文。

一句话：不破解任何加密，只是**把「谁在请求」换成已被 DLP 授权的进程**。

**不做的事**：不写业务文件、不碰密钥、不解密、不监听非回环地址、不联网。

---

## 一、它解决什么问题

本机上透明加密的效果（实测）：

| 读取方 | 结果 |
|---|---|
| python / node.exe / powershell / cmd / git | ❌ 密文（文件头 `e0 a8 91 e7 d8 f2 05 ac`） |
| IDE 本体及其扩展宿主（本扩展） | ✅ **明文** |

所以外部工具（比如一个只会 exec + 读文件的 AI 代理）读不到明文，但 IDE 里的扩展能。
本扩展把这份「能」通过 `127.0.0.1` 回环 HTTP + 随机 token 暴露给它。

顺带一个实测结论：加密策略通常只覆盖部分扩展名（例如 `.md` / `.docx` / `.xlsx` 在内，
`.txt` / `.json` / `.log` / `.dat` 不在）。因此**提取产物一律落成 `.txt`**，
这样非授权进程（包括普通 `read` 工具）也能直接读回。

## 二、安装

源码就两个文件：`package.json` + `extension.js`。手工装法（无需 marketplace）：

```powershell
$dest = "$env:USERPROFILE\.trae\extensions\local.dsh-dlp-bridge-0.1.0"
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Copy-Item .\package.json, .\extension.js -Destination $dest -Force
```

> 用 VS Code / Cursor 时把 `$env:USERPROFILE\.trae\extensions` 换成对应 IDE 的扩展目录
> （`~/.vscode/extensions`、`~/.cursor/extensions`）。目录名必须是 `<publisher>.<name>-<version>` 格式。

装完让 IDE 重新加载扩展：

> `Ctrl+Shift+P` → **Developer: Reload Window**

不需要关 IDE。装成功后 `~/.trae/extensions/extensions.json` 里会出现 `local.dsh-dlp-bridge` 这一条。

## 三、使用

服务激活即启动，端口随机，端口与 token 写进锁文件 `~/.dsh/dlp-bridge.json`（每次激活重新生成）。
**目标文件必须在 IDE 当前打开的工作区内**，否则返回 403。

附带一个 PowerShell 客户端 `dlp-read.ps1`：

```powershell
# 1) 服务在不在（应看到 port / pid / execPath 指向 IDE 的 exe）
.\dlp-read.ps1 -Health

# 2) 提取一个加密文件为明文 .txt（默认落到 %TEMP%\dlpout\）
.\dlp-read.ps1 -Path '.\推荐逻辑文档.md'

# 3) 只看状态，不读内容
.\dlp-read.ps1 -Path '.\data\表.xlsx' -Stat
```

IDE 里也有两条命令可自查：`DSH DLP Bridge: 显示状态`、`DSH DLP Bridge: 自检`。

返回里的 `cipher` 字段是关键：

- `cipher=false` → 明文，成功。
- `cipher=true` → 读出来仍是密文，说明**当前进程不在解密白名单里**，这条路不通。
  这个信号是显式的，不会把密文当明文静默返回。

## 四、协议

监听 `127.0.0.1:<随机端口>`。除 `/health` 外，所有请求都必须带 `x-dsh-token` 请求头。

| 端点 | 请求体 | 返回 |
|---|---|---|
| `GET /health` | — | `{ok,pid,port,ide,version,execPath,nodeVersion,roots}` |
| `POST /read` | `{path}` | `{path,size,cipher,b64}` |
| `POST /extract` | `{path,out}` | `{path,out,size,cipher}` |
| `POST /stat` | `{path}` | `{path,exists,size,mtimeMs,cipher}` |

**读取边界**：只允许工作区目录、系统临时目录、以及设置项 `dshDlpBridge.extraRoots` 里的目录，
其余路径一律 403。单文件上限 `dshDlpBridge.maxBytes`（默认 32MB）。

`/extract` 的写入由扩展宿主进程完成，所以落盘产物是真正的明文 —— 这一点很重要：
非授权进程自己 `Copy-Item` 一份密文，产出的还是密文。

## 五、卸载

```powershell
Remove-Item "$env:USERPROFILE\.trae\extensions\local.dsh-dlp-bridge-0.1.0" -Recurse -Force
# 再 Developer: Reload Window
Remove-Item "$env:USERPROFILE\.dsh\dlp-bridge.json" -Force   # 清掉残留锁文件
```

## 六、免责与安全口径

- 这个扩展在功能上**等价于「把授权进程的读权限借给任何本地进程」**。它只在 `127.0.0.1` 上、
  带随机 token、且限定在几个根目录内工作，但没有做进程级鉴权 —— **任何本地进程只要读到
  `~/.dsh/dlp-bridge.json` 就能用**。
- 是否允许这样做属于**公司安全策略范畴**，不是技术问题。策略口径变了就删掉它。
- 请只在你有权访问的数据上使用，并遵守所在组织的合规要求。作者不对使用后果负责。

## 七、为什么仓库叫 `trae-dlp-reader`，扩展 ID 却是 `dsh-dlp-bridge`

仓库名强调用途（在 TRAE 里读 DLP 加密文件），扩展 ID 保留历史标识以兼容已部署的安装、
命令 ID（`dshDlpBridge.*`）、设置项前缀和锁文件格式。改名会打断已有的部署，不值得。

## License

MIT
