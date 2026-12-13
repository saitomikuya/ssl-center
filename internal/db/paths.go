package db

import (
	"context"
	"database/sql"
	"errors"
	"path"
	"strings"

	"ssl-center/internal/model"
)

var ErrPathConflict = errors.New("部署路径已被占用，证书链、私钥和签发者文件在同一主机上必须使用不同路径")
var ErrPathInvalid = errors.New("部署文件需要使用绝对路径，不能指向目录")

func normalizePaths(dep *model.Deployment) error {
	for i, p := range []*string{&dep.FullchainPath, &dep.PrivkeyPath, &dep.IssuerPath} {
		v := strings.TrimSpace(*p)
		if i == 2 && v == "" {
			continue
		}
		if !path.IsAbs(v) || strings.ContainsRune(v, 0) || strings.HasSuffix(v, "/") || path.Clean(v) == "/" {
			return ErrPathInvalid
		}
		*p = path.Clean(v)
	}
	return nil
}

func checkPaths(ctx context.Context, conn *sql.DB, dep *model.Deployment) error {
	if err := normalizePaths(dep); err != nil {
		return err
	}
	set := map[string]bool{}
	for _, v := range []string{dep.FullchainPath, dep.PrivkeyPath, dep.IssuerPath} {
		if v == "" {
			continue
		}
		if set[v] {
			return ErrPathConflict
		}
		set[v] = true
	}
	rows, err := conn.QueryContext(ctx, "SELECT fullchain_path,privkey_path,issuer_path FROM deployments WHERE host_id=? AND id<>?", dep.HostID, dep.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var a, b, c string
		if err := rows.Scan(&a, &b, &c); err != nil {
			return err
		}
		for _, v := range []string{a, b, c} {
			if v != "" && set[path.Clean(strings.TrimSpace(v))] {
				return ErrPathConflict
			}
		}
	}
	return rows.Err()
}
func (d *DB) CheckDeploymentPaths(ctx context.Context, dep *model.Deployment) error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	conn, err := d.conn()
	if err != nil {
		return err
	}
	return checkPaths(ctx, conn, dep)
}

// Flag historical collisions without rewriting existing Caddy paths.
func markCollisions(ctx context.Context, conn *sql.DB, out []DeploymentOverview, certID int64) error {
	type key struct {
		host int64
		name string
	}
	seen := map[key]int64{}
	conflicts := map[int64]bool{}
	add := func(id, host int64, paths ...string) {
		for _, p := range paths {
			if p == "" {
				continue
			}
			k := key{host, path.Clean(strings.TrimSpace(p))}
			if prev, ok := seen[k]; ok {
				conflicts[id] = true
				conflicts[prev] = true
			}
			seen[k] = id
		}
	}
	if certID == 0 {
		for _, v := range out {
			d := v.Deployment
			add(d.ID, d.HostID, d.FullchainPath, d.PrivkeyPath, d.IssuerPath)
		}
	} else {
		rows, err := conn.QueryContext(ctx, `SELECT id,host_id,fullchain_path,privkey_path,issuer_path FROM deployments WHERE host_id IN (SELECT host_id FROM deployments WHERE certificate_id=?)`, certID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, host int64
			var a, b, c string
			if err := rows.Scan(&id, &host, &a, &b, &c); err != nil {
				return err
			}
			add(id, host, a, b, c)
		}
		if err := rows.Err(); err != nil {
			return err
		}
	}
	for i, v := range out {
		out[i].PathConflict = conflicts[v.Deployment.ID]
	}
	return nil
}
