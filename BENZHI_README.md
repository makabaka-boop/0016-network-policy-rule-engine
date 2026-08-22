# Network Policy Rule Engine — 评测打包说明

本项目是一个纯 Go 后端服务：网络访问策略规则引擎，面向网络安全与运维工程师，
负责访问控制规则的统一录入、校验、冲突/遮蔽检测、网络流评估与决策留痕。服务为
纯 API，默认监听 `8080` 端口，数据存储在 PostgreSQL 14+ 中。

## 标准构建 / 运行 / 测试命令

```sh
go build ./...          # 编译整个项目
go run ./cmd/server     # 启动服务（需提供 DATABASE_URL）
go test ./...           # 运行单元测试
```

启动示例（需要可用的 PostgreSQL）：

```sh
export DATABASE_URL="postgres://user:pass@localhost:5432/npre?sslmode=disable"
go run ./cmd/server
```

## 打包镜像

```sh
chmod +x build_benzhi_docker.sh
./build_benzhi_docker.sh my-go-task            # 默认 linux/amd64
./build_benzhi_docker.sh my-go-task linux/arm64
```

## 进入容器验证

```sh
docker run -it my-go-task:latest
# 容器内：
#   go build ./...
#   go test ./...
#   go version
```

镜像基于官方 `golang:1.22`，保留完整 Go 工具链，构建阶段已通过
`go mod download` 预下载依赖，容器离线即可编译与测试。
