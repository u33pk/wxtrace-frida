# wxtrace-frida

基于 frida-gum-devkit 的用户态基本块 trace 工具，不依赖 frida-server。

## 目标

- 不依赖 frida-server，静态链接 `libfrida-gum.a`
- 产出与 `wxtrace-analyzer` 兼容的 `.trace` 文件（288 字节固定 slot）
- 最终通过 ptrace 注入到任意 Android 进程

## 当前状态

第一阶段原型已完成：
- `agent.so`：使用 `GumStalker` 在每个 basic block 入口插入 callout，捕获完整 `GumCpuContext`，写入 `trace_bb_enter` 记录
- `test_runner`：自测试程序，链接 `agent.so` 验证格式
- `cli/wxtrace_frida.py`：控制脚本，支持 `self-test` 模式

`inject` 模式（ptrace 远程 dlopen）待实现。

## 目录

```
wxtrace-frida/
├── agent/
│   ├── trace_agent.c      # agent 主体
│   ├── test_runner.c      # 自测程序
│   └── wxtrace_format.h   # 288B trace 格式定义
├── cli/
│   └── wxtrace_frida.py   # Python CLI
├── lib/                   # 放 frida-gum-devkit（不提交到 git）
├── build.sh
└── README.md
```

## 下载 frida-gum-devkit

从 Frida 官方 release 下载对应版本的 devkit，解压到 `lib/`：

```bash
cd wxtrace-frida/lib
# 例如 Android ARM64:
# https://github.com/frida/frida/releases/download/16.x.x/frida-gum-devkit-16.x.x-android-arm64.tar.xz
tar -xf frida-gum-devkit-*.tar.xz
# 应得到 frida-gum.h 和 libfrida-gum.a
```

## 依赖

- Android NDK（默认 `/home/orz/Soft/Sdk/ndk/29.0.14206865`，可通过 `NDK_HOME` 覆盖）
- `aarch64-linux-android35-clang`
- adb

## 构建

```bash
cd wxtrace-frida
./build.sh
```

输出：
- `build/agent.so`（约 11MB，strip 后）
- `build/test_runner`

## 自测试

```bash
python3 cli/wxtrace_frida.py self-test --out test.trace
```

这会把 `agent.so` 和 `test_runner` 推送到设备，运行测试程序，pull 回 `test.trace`。

## 验证 trace 格式

```python
import struct
p = open('test.trace','rb').read()
slot=288
for i in range(len(p)//slot):
    typ,flags,pad,tid,pc,ts = struct.unpack_from('<BBHIQQ', p, i*slot)
    print(i, typ, hex(pc), ts)
```

## 已知限制

- 目前只能 trace 当前线程（`follow_me`）。远程线程注入待实现。
- `pstate` 字段只填了 `nzcv`，不是完整 PSTATE。
- agent.so 较大（11MB），后续可进一步裁剪 / strip。
- 直接在目标进程内写文件，对应用可见。

## License

TBD
