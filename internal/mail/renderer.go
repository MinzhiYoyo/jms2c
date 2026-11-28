package mail

import (
	"bytes"
	"fmt"
	htmpl "html/template"
	"text/template"

	"jms2c/internal/config"
)

// renderer generates text/html bodies for the R3 email catalog.
//
// The catalog is deliberately closed: keeping retired templates out of the
// renderer ensures a stale outbox row cannot silently reuse an old flow.
type renderer struct {
	cfg       *config.Config
	templates map[string]templateSet
}

type templateSet struct {
	subject string
	text    *template.Template
	html    *htmpl.Template
}

func newRenderer(cfg *config.Config) *renderer {
	product := cfg.Mail.ProductName
	if product == "" {
		product = "jms2c"
	}

	txs := map[string]struct{ subj, text, html string }{
		TemplateAccountCreated: {
			subj: `您的 {{product}} 账号已创建`,
			text: `您好 {{.user_name}}，

管理员已为您创建 {{product}} 账号。

登录邮箱：{{.email}}
登录地址：{{.login_url}}

管理员已设置初始密码，请向管理员索取后登录，并尽快修改密码。

如非本人操作，请联系管理员。`,
			html: `<p>您好 {{.user_name}}，</p>
<p>管理员已为您创建 <strong>{{product}}</strong> 账号。</p>
<ul>
<li>登录邮箱：{{.email}}</li>
<li>登录地址：<a href="{{.login_url}}">{{.login_url}}</a></li>
</ul>
<p>管理员已设置初始密码，请向管理员索取后登录，并尽快修改密码。</p>
<p>如非本人操作，请联系管理员。</p>`,
		},
		TemplateEmailChanged: {
			subj: `您的 {{product}} 账号邮箱已变更`,
			text: `您好 {{.user_name}}，

您的账号邮箱已于 {{.changed_at}} 变更为当前邮箱。
登录地址：{{.login_url}}

如需帮助，请联系管理员。`,
			html: `<p>您好 {{.user_name}}，</p>
<p>您的账号邮箱已于 {{.changed_at}} 变更为当前邮箱。</p>
<p>登录地址：<a href="{{.login_url}}">{{.login_url}}</a></p>
<p>如需帮助，请联系管理员。</p>`,
		},
		TemplatePasswordReset: {
			subj: `您的 {{product}} 密码已被重置`,
			text: `您好 {{.user_name}}，

管理员已于 {{.reset_at}} 重置您的账号密码。
新密码由管理员单独提供，请登录后尽快修改。

登录地址：{{.login_url}}

如非本人操作，请联系管理员。`,
			html: `<p>您好 {{.user_name}}，</p>
<p>管理员已于 {{.reset_at}} 重置您的账号密码。</p>
<p>新密码由管理员单独提供，请登录后尽快修改。</p>
<p>登录地址：<a href="{{.login_url}}">{{.login_url}}</a></p>
<p>如非本人操作，请联系管理员。</p>`,
		},
		TemplatePasswordChanged: {
			subj: `您的 {{product}} 密码已更改`,
			text: `您好 {{.user_name}}，

您的密码已于 {{.changed_at}} 更改。

如您未进行此操作，请立即联系管理员。`,
			html: `<p>您好 {{.user_name}}，</p>
<p>您的密码已于 {{.changed_at}} 更改。</p>
<p>如您未进行此操作，请立即联系管理员。</p>`,
		},
		TemplateLinkRotated: {
			subj: `您的 {{product}} 下载链接已重置`,
			text: `您好 {{.user_name}}，

您的下载链接已于 {{.rotated_at}} 重置。旧链接已失效。
请在账号页面查看当前下载链接。

如非本人操作，请立即联系管理员。`,
			html: `<p>您好 {{.user_name}}，</p>
<p>您的下载链接已于 {{.rotated_at}} 重置。旧链接已失效。</p>
<p>请在账号页面查看当前下载链接。</p>
<p>如非本人操作，请立即联系管理员。</p>`,
		},
		TemplateAccountDisabled: {
			subj: `您的 {{product}} 账号已被禁用`,
			text: `您好 {{.user_name}}，

您的账号已于 {{.disabled_at}} 被禁用。请联系管理员了解详情。`,
			html: `<p>您好 {{.user_name}}，</p>
<p>您的账号已于 {{.disabled_at}} 被禁用。请联系管理员了解详情。</p>`,
		},
		TemplateAccountEnabled: {
			subj: `您的 {{product}} 账号已启用`,
			text: `您好 {{.user_name}}，

您的账号已于 {{.enabled_at}} 被启用。欢迎回来！`,
			html: `<p>您好 {{.user_name}}，</p>
<p>您的账号已于 {{.enabled_at}} 被启用。欢迎回来！</p>`,
		},
		TemplateArtifactUpdated: {
			subj: `{{product}} 内容已更新`,
			text: `您好 {{.user_name}}，

产物 {{.artifact_name}} 已于 {{.updated_at}} 更新。
{{if .size}}大小：{{.size}}
{{end}}{{if .sha256_short}}SHA-256：{{.sha256_short}}
{{end}}{{if .download_url}}下载：{{.download_url}}
{{end}}
如需调整通知设置：{{.notifications_url}}`,
			html: `<p>您好 {{.user_name}}，</p>
<p>产物 <strong>{{.artifact_name}}</strong> 已于 {{.updated_at}} 更新。</p>
{{if .size}}<p>大小：{{.size}}</p>{{end}}
{{if .sha256_short}}<p>SHA-256：{{.sha256_short}}</p>{{end}}
{{if .download_url}}<p><a href="{{.download_url}}">下载</a></p>{{end}}
<p>如需调整通知设置：<a href="{{.notifications_url}}">{{.notifications_url}}</a></p>`,
		},
		TemplateRunFailed: {
			subj: `{{product}} 任务运行失败`,
			text: `任务 {{.job_name}} 运行失败。

运行 ID：{{.run_id}}
错误：{{.error}}

查看详情：{{.run_url}}`,
			html: `<p>任务 <strong>{{.job_name}}</strong> 运行失败。</p>
<ul>
<li>运行 ID：{{.run_id}}</li>
<li>错误：{{.error}}</li>
</ul>
<p><a href="{{.run_url}}">查看详情</a></p>`,
		},
	}

	funcMapText := template.FuncMap{
		"publicURL": cfg.PublicURL,
		"product":   func() string { return product },
	}
	funcMapHTML := htmpl.FuncMap{
		"publicURL": cfg.PublicURL,
		"product":   func() string { return product },
	}

	r := &renderer{
		cfg:       cfg,
		templates: make(map[string]templateSet, len(txs)),
	}
	for name, entry := range txs {
		textT := template.Must(template.New("text").Funcs(funcMapText).Parse(entry.text))
		htmlT := htmpl.Must(htmpl.New("html").Funcs(funcMapHTML).Parse(entry.html))
		r.templates[name] = templateSet{
			subject: entry.subj,
			text:    textT,
			html:    htmlT,
		}
	}
	return r
}

// defaultTemplateData fills the optional fields so a missing payload value
// renders as an empty string instead of "<no value>".
func (r *renderer) defaultTemplateData(to string, payload map[string]any) map[string]any {
	data := make(map[string]any, len(payload)+20)
	for k, v := range payload {
		data[k] = v
	}
	// The account address is always the actual recipient; a payload value must
	// never make the mail show a different (for example old) address.
	data["email"] = to
	// Links owned by the mail layer always come from public_url, never from a
	// caller-supplied payload.
	data["login_url"] = r.cfg.PublicURL("/login")
	data["notifications_url"] = r.cfg.PublicURL("/account/notifications")
	for _, key := range []string{
		"user_name", "changed_at", "reset_at", "rotated_at",
		"disabled_at", "enabled_at", "artifact_name", "updated_at",
		"size", "sha256_short", "download_url", "job_name", "run_id",
		"error", "run_url",
	} {
		if _, ok := data[key]; !ok {
			data[key] = ""
		}
	}
	return data
}

func (r *renderer) render(name, to string, payload map[string]any) (*Message, error) {
	tpl, ok := r.templates[name]
	if !ok {
		return nil, fmt.Errorf("unknown template: %s", name)
	}

	data := r.defaultTemplateData(to, payload)

	// Compute subject.
	var subjBuf bytes.Buffer
	funcMap := template.FuncMap{
		"publicURL": r.cfg.PublicURL,
		"product": func() string {
			p := r.cfg.Mail.ProductName
			if p == "" {
				return "jms2c"
			}
			return p
		},
	}
	tsubj := template.Must(template.New("subj").Funcs(funcMap).Parse(tpl.subject))
	if err := tsubj.Execute(&subjBuf, data); err != nil {
		return nil, fmt.Errorf("render subject: %w", err)
	}

	var textBuf bytes.Buffer
	if err := tpl.text.Execute(&textBuf, data); err != nil {
		return nil, fmt.Errorf("render text: %w", err)
	}

	var htmlBuf bytes.Buffer
	if err := tpl.html.Execute(&htmlBuf, data); err != nil {
		return nil, fmt.Errorf("render html: %w", err)
	}

	fromAddr := r.cfg.SMTP.FromAddress
	fromName := r.cfg.SMTP.FromName
	if fromName == "" {
		fromName = r.cfg.Mail.ProductName
	}
	if fromName == "" {
		fromName = "jms2c"
	}

	return &Message{
		To:          to,
		Template:    name,
		Subject:     subjBuf.String(),
		Text:        textBuf.String(),
		HTML:        htmlBuf.String(),
		FromAddress: fromAddr,
		FromName:    fromName,
	}, nil
}
