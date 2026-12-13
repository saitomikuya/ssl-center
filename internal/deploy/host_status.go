package deploy

import (
	"context"
	"fmt"
	"strings"

	"ssl-center/internal/model"
)

// CheckHostStatus uses only the saved, previously verified target. It avoids
// SFTP, container enumeration, configuration reads and docker exec.
func (t *Transport) CheckHostStatus(ctx context.Context, host *model.Host) model.HostStatus {
	status := model.HostStatus{CaddyStatus: model.CaddyStatusUnknown}
	if host == nil || !host.CanRefreshStatus() {
		status.Message = "请先手动测试连接"
		return status
	}
	local := isLocalHost(host)
	run := func(command string) (*model.ExecResult, error) { return t.execLocal(ctx, command, nil) }
	status.Message = "本机可访问"
	if !local {
		// Use a detached strict snapshot. A concurrent key reset must never
		// convert this into a first-use connection or write a fingerprint.
		pinned := *host
		pinned.ID = 0
		pinned.HostKeyPolicy = model.HostKeyPolicyStrict
		client, _, cleanup, err := t.dialSSH(ctx, &pinned)
		if cleanup != nil {
			defer cleanup()
		}
		if err != nil {
			status.Message = t.redact(err.Error())
			return status
		}
		defer client.Close()
		stop := context.AfterFunc(ctx, func() { _ = client.Close() })
		defer stop()
		run = func(command string) (*model.ExecResult, error) { return t.execOnSSHClient(ctx, client, command, nil) }
		status.Message = "SSH 已连通"
	}
	status.OK = true
	if !host.CaddyEnabled {
		return status
	}
	// As in the full check, a remote machine may be reachable with Caddy down.
	status.OK = !local
	container := strings.TrimSpace(host.CaddyContainer)
	if model.ValidateContainerName(container) != nil {
		status.Message += "，Caddy 容器名无效"
		return status
	}
	cmd := fmt.Sprintf("docker inspect --type container --format '{{.State.Status}}' %s", model.ShellQuote(container))
	res, err := run(cmd)
	if err != nil || res == nil || res.ExitCode != 0 {
		status.Message += "，无法读取 Caddy 容器状态，请测试连接查看详情"
		return status
	}
	switch strings.TrimSpace(res.Stdout) {
	case "running":
		status.OK = true
		status.CaddyStatus = model.CaddyStatusRunning
		status.Message += "，Caddy 运行中"
	case "created", "paused", "restarting", "exited", "dead", "removing":
		status.CaddyStatus = model.CaddyStatusStopped
		status.Message += "，Caddy 未正常运行，请测试连接查看详情"
	default:
		status.Message += "，Caddy 容器状态未知，请测试连接查看详情"
	}
	return status
}
