# 从空白机器到 RK3588 固件

在仓库根目录执行 `./efw --help`。各命令支持 `--help`。默认目标是正点原子 ATK-DLRK3588 的 06 配置。签名可选本地测试或交给独立签名者。

## 1. 初始化

建议使用 x86-64 Ubuntu 22.04 和 ext4，给 SDK、缓存和编译产物预留约 250 GiB。以普通用户运行，确保 `docker info` 成功。宿主机需要 Python 3.9+、Git、curl、bzip2、GNU coreutils 和 flock。固件编译依赖装在 Docker 内。

```sh
sudo apt update
sudo apt install -y git docker.io python3 curl bzip2 util-linux coreutils openssl
export TMPDIR="${TMPDIR:-$HOME/.local/tmp}"
mkdir -p "$TMPDIR"
docker info
```

沿用机器上的 `http_proxy`、`https_proxy`、`no_proxy` 和 `all_proxy`。容器内的代理地址也要能连通。使用项目目录时请取消旧的 `EFW_WORK` 设置。脚本自动创建权限为 0700 的本地数据目录。如要提前放入 SDK 压缩包，可先执行 `mkdir -m 700 cache`。

从正点原子取得 [manifest/archive.json](../manifest/archive.json) 指定的
`atk_dlrk3588_linux6.1_release_v1.0.0_20260417.tar.gz`。仓库没有固定的官方下载地址。以下三种方式任选一种。

```sh
# 已经取得本地压缩包
./efw setup --archive /path/to/atk_dlrk3588_linux6.1_release_v1.0.0_20260417.tar.gz

# 或者使用有权访问的 HTTPS 文件直链，不能是网盘分享页面
./efw setup --sdk-url "$SDK_URL"

# 或者已将原文件按上述名称放进 cache/，或已完成过初始化
./efw setup
```

首次初始化校验压缩包、解压并离线检出厂商项目，保留 `sdk/pristine/`，在 `sdk/development/` 应用补丁和新增文件。随后获取并核验四个额外的 Buildroot 包，构建编译和签名镜像。下载直链只在缓存不存在时使用。

重复执行会复用已有的两份 SDK 和缓存，并重新运行 Docker 镜像构建。它不会自动更新现有开发树中的补丁。若上次初始化中断，先检查 `sdk/initial/` 和已有 SDK，备份本地修改后再处理。完整的校验和重建步骤见[准备说明](preparation.md)。

## 2. 日常开发

直接修改 `sdk/development/` 下的源码。日常编译复用这份 SDK 和中间产物，无需每次复制整个目录。容器通过临时挂载限制部分脚本的并行度，磁盘上的原脚本保持不变。

```sh
./efw build --configure-only
./efw build -j 16
```

第一条可选，只做配置检查。第二条直接在 `sdk/development/` 调用容器内的 `build.sh`，默认并行度为 2，可用 `-j 1` 到 `-j 32` 调整。保留中间产物，U-Boot 仍会清理重编。每次自动创建 `output/build-06-*/`，日志在 `build.log`，未签名包在 `profile-06/owner/`。

仅完整成功的 06 构建会更新 `dist/latest-06.json`，记录路径和清单摘要。失败、仅配置和 01 构建都会保留上一次成功的 06 记录。签名前核对打印的路径和摘要，尤其是在上次构建失败后。需要指定历史版本时，给 `sign`、`verify` 或 `export-signing` 同时传入 `--bundle /path/to/owner --manifest-sha256 "$MANIFEST_SHA256"`，使用可信渠道得到的摘要。

如需原厂未签名固件，单独运行 `./efw build --profile 01`。此模式从原始 SDK 创建独立副本，结果在 `output/build-01-*/stock-01/update.img`。正式发布前的干净重建见[开发说明](local-development.md)。

## 3A. 自己签名并验证

仅在可信主机上签名。开发测试使用单独的测试密钥。私钥保存在源码仓库、SDK、容器挂载目录和交付目录之外。以下密钥生成命令只在全新目录中执行一次。已有匹配的 RSA-2048 密钥和证书时跳过。

```sh
(
    umask 077
    mkdir "$HOME/efw-keys" && cd "$HOME/efw-keys" || exit 1
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out owner.key
    openssl req -new -x509 -sha256 -key owner.key -out owner.crt \
        -days 3650 -subj /CN=firmware-owner
)
```

在仓库根目录选择一个新的输出目录。

```sh
./efw sign --key "$HOME/efw-keys/owner.key" --cert "$HOME/efw-keys/owner.crt" \
    --out output/signed-01
./efw verify --cert "$HOME/efw-keys/owner.crt" --image output/signed-01/update.img
```

省略 `--out` 时自动生成 `output/signed-*/`。签名工具在禁网容器中运行，会执行交付包内的二进制工具。只对可信来源的构建使用私钥。

## 3B. 交给其他人离线签名

```sh
./efw export-signing
```

将打印出的整个 `dist/handoff-*/` 目录交付给对方，保留可执行权限。也可以用 `--out` 指定一个新的目录。交付物包含 `owner/`、独立启动器 `efw-sign`、镜像 `efw-sign-image.tar`、`README.md` 和 `SHA256SUMS`。导出无需任何签名密钥。

通过独立可信渠道发送两条摘要。接收方将外层摘要设为 `PACKAGE_SHA256`，将内层摘要设为 `MANIFEST_SHA256`，在交付目录里按[接收和签名说明](../signing/README.md#receiving-an-exported-signing-package)操作。对方只需要 x86-64 Linux、Docker、Python 3、OpenSSL 和自己的密钥，无需源码仓库和 SDK。导出命令不向外发送文件。

## 4. 将源码改动保存到 Git 仓库

```sh
./efw export
./efw export --write
git status --short
git diff -- patches overlay manifest
```

默认预览，只有 `--write` 会写入。对清单外的源码，预览和写入时都要指定 `--include u-boot/include/my_board.h`，多个路径重复传参。自行审核新增文件和补丁。本页的构建和导出命令不会推送 Git、烧录开发板或写入 OTP、RPMB。

## 5. 开发板测试与 DICE

普通固件的烧录和回读校验见[远程开发板测试](local-development.md#test-on-the-windows-host)。刷机前请先备份数据。普通 06 固件会替换板上现有的 DICE 运行环境。

开发板 `49bb4dccb88f6d4d` 已完成 HUK 初始化，**不要重复写入**。在原测试主机上保留配套的公开证书和固件测量记录后，可直接运行 `python3 -B tests/dice_hil.py`，验证挑战签名和 TLS 1.3 双向认证。测试依赖、证书有效期和结果见[实板测试记录](../dice/README.md#physical-dice-test-on-2026-12-15)。

如需重新构建 [DICE 实验固件](../dice/README.md#read-only-otp-boot-test)，先完成第 2 步。签名和验证时必须显式传入实验构建输出的 `--bundle` 和 `--manifest-sha256`，否则默认选择最近一次成功的普通 06 构建。
