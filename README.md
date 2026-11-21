# fprint

专门的 Web 指纹探测工具（Go 单文件静态二进制）。与 `fpscan` 分工：

- **fpscan**：端口扫描 + 服务 banner + Web 根发现（scan 第 2 步）
- **fprint**：只做指纹（scan 第 4 步）——被动规则 + 主动路径 + Wappalyzer + WAF + 暴露面

输入是 URL / `host:port` / 裸域名列表，不做端口扫描。

## 能力

- 142 条自研规则：Jeecg-Boot、JimuReport（积木报表）、若依 RuoYi、JeeSite、Erupt、BladeX、
  通达/泛微/致远/蓝凌/用友/金蝶、Tomcat、Spring、Nginx、CMS、面板、中间件、大数据、安防设备
- 1888 条 Wappalyzer 技术签名（headers/cookies/meta/html/scripts/css/url + implies/excludes + 版本模板）
- 主动路径探测（默认开）：按未命中规则动态生成，≤120 条/目标
- 错误页签名：Tomcat 404、Spring Whitelabel 等从任意 4xx/5xx 探测页回捞
- favicon mmh3（FOFA icon_hash）、WAF 识别、暴露面检查（actuator/swagger/druid/nacos/.git 等）
- 证据来源标注：`sources` 字段区分 `rule` / `active` / `wappalyzer`
- GBK/GB2312 解码、HTTP/HTTPS 自动回退、代理与代理池

## 编译

源码位于 `src/`，根目录 `Makefile` 是构建入口：

```bash
make                 # 当前平台 -> dist/fprint(.exe)
make windows-amd64   # 单目标
make cross           # 六平台 -> dist/
make test            # go test ./...
```

Windows 上用 `mingw32-make` 替代 `make`。Go 不在 PATH 时显式传入：

```bash
mingw32-make GO=D:/Tools/go/bin/go.exe cross
```

## 用法

```bash
# 单目标
fprint -u https://example.com

# URL 列表（scan 主用法）
fprint -uf recon/web-urls.txt -t 20 -time 3 \
  -json -silent -o recon/fprint.jsonl -fp-out recon/fingerprints.jsonl

# host:port 列表（来自 naabu/fpscan）
fprint -l recon/ports.txt -t 30 -json -silent -o recon/fprint.jsonl

# 只做被动（快、低调；会漏 Jeecg/JimuReport 这类上下文部署的产品）
fprint -uf urls.txt -af=false -json -o out.jsonl

# 代理 / 代理池
fprint -uf urls.txt -proxy http://127.0.0.1:7897
fprint -uf urls.txt -pp-api "http://127.0.0.1:8900/get?n=50" -pp-check
```

### 参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `-u` / `-uf` / `-l` | — | URL / URL 文件 / URL 或 host:port 文件 |
| `-t` | 20 | 目标并发 |
| `-time` | 3 | 超时秒数 |
| `-af` | true | 主动路径指纹 |
| `-ap` | 120 | 每目标最大探测路径数 |
| `-wapp` | true | Wappalyzer |
| `-waf` | true | WAF 识别 |
| `-json` / `-o` | — | 原始 JSONL / 文件 |
| `-fp-out` | — | 派生指纹 JSONL（host,product,version,...） |
| `-rules` / `-dump-rules` | — | 追加规则 / 导出内置规则 |
| `-proxy` / `-pp*` | — | 单代理 / 代理池 |

## 输出

原始 JSONL 与 fpscan 一致，额外带 `sources`：

```json
{"host":"10.0.0.5","port":8080,"protocol":"http","status":200,
 "url":"http://10.0.0.5:8080/","title":"JeecgBoot",
 "tech":["Jeecg-Boot","Apache Tomcat","Nginx"],
 "versions":["Apache Tomcat 9.0.83"],"cms":"","favicon":-123456789,
 "sources":{"Jeecg-Boot":"active","Apache Tomcat":"rule","Nginx":"wappalyzer"},
 "waf":"安全狗","exposure":["exposure:actuator-env"]}
```

`-fp-out` 生成 POC 联动用的指纹表：

```json
{"host":"10.0.0.5","port":8080,"url":"...","product":"Jeecg-Boot","version":"","source":"active"}
```

## 已知限制

- `js`/`dom`/`xhr` 类 Wappalyzer 签名需要执行 JS，不支持（约 871 条 js-only 技术会漏一部分）
- 主动指纹默认开启；WAF 敏感目标用 `-af=false` 或 `-ap 20`
- 特征全藏在登录后的目标，未认证状态无法判定
