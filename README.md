# 隔空投送兼容Sileo

隔空投送deb文件可选择sileo打开。

- 作者：Ntonia
- 分类：工具
- 环境：Dopamine 无根（rootless, iphoneos-arm64）/ 隐根（RootHide, iphoneos-arm64e），iOS 15.0–17.3.1
- 版本：1.0.0，无设置项，常开
- 包名：com.ntonia.airdropdeb2sileo

## 效果

隔空投送收到 deb 时，系统弹窗原本只有 App Store / 使用“文件”打开 /
拒绝，没有 Sileo 选项。本插件把弹窗改成：

1. 用 Sileo 打开（置顶）
2. 使用“文件”打开
3. 拒绝

App Store 选项和「需要使用 App Store 中的 App」提示一并去掉。
点「用 Sileo 打开」接受文件，落地后自动转交 Sileo 安装页；
点「文件」只落文件 App，不转交。没有桌面图标，不写日志。

## 机制

判定层在 sharingd（隐根注入不保证），提示呈现层在 SpringBoard，
所以钩 SpringBoard 弹窗构建：识别隔空投送未知 handler 弹窗后
重排选项。另有一份 dylib 注入 sharingd 钩 LS 打开入口作第二层。
只拦 deb，其他文件原样；Sileo 没装时弹窗回落系统原样，不吞文件；
多 deb 逐个落地逐个转交。

已否决路线：helper App 声明 deb UTI（真机实证 LS 不把越狱 App
算作 handler，Sileo 自己也查不到）；改 Sileo Info.plist；
注入 lsd 伪造 handler。

## 图标

夕熙定版图标（青绿底白立方体），
512×512 PNG 打进包，control Icon 指向仓库 raw 直链
https://raw.githubusercontent.com/ytj291148207-design/AirDropDeb2Sileo-Jailbreak/main/icon.png
（Sileo 不认包内 file:// 本地图标，双包同此直链）。

## 构建

本地 Linux Theos + LLVM 24 clang/lld（老 clang 编的 arm64e 会让
SpringBoard 安全模式，勿用，build.sh 带 subtype 0x80000002 断言）。
`./build.sh` 出无根 + 隐根两包到 dist/（gzip）。
编译成功不等于真机可用。

## 真机测试清单

1. 覆盖装对应体系包，注销。桌面 Deb直达图标应消失。
2. 隔空投送单个 deb：弹窗顺序 用 Sileo 打开 / 文件 / 拒绝，
   无 App Store；点 Sileo 进安装页。
3. 点「文件」只落文件；投照片/PDF 不受影响。
4. 多 deb 逐个转交不丢文件。
