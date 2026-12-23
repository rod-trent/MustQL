# Query packs

A pack is a folder of `.mql` files. Each file is a MustQL query with metadata comments:

```mustql
// @id mustql/remote-to-eval
// @name Remote input reaches eval
// @severity error
// @description Remote or external input flows to eval, exec, or Function.
Flows
| where SourceKind in ("remote", "local")
| where SinkKind == "code"
| where Sanitized == false
| project File, Function, Source, SinkCall, StartLine, SinkLine, Path
```

## Built-in security pack

| Id | What it finds |
| --- | --- |
| `mustql/remote-to-eval` | Remote or local input flows to `eval`, `exec`, or `Function` |
| `mustql/remote-to-command` | Input flows to a command sink |
| `mustql/remote-to-sql` | Input flows to SQL `execute` |
| `mustql/dangerous-eval` | Any `eval`, `exec`, or `Function` call |
| `mustql/dangerous-deserialize` | `pickle` or unsafe YAML load |
| `mustql/command-sinks` | Command execution APIs |
| `mustql/remote-to-helper` | Remote input passed into a helper that reaches a sink |
| `mustql/hardcoded-secret` | Secret-like string literals |
| `mustql/remote-to-path` | Input flows to a file open or read API |
| `mustql/remote-to-html` | Input flows to an HTML write API such as `innerHTML` |
| `mustql/remote-to-ssrf` | Input flows to an outbound HTTP API |
| `mustql/remote-to-ssti` | Input flows to a server-side template API |
| `mustql/remote-to-xxe` | Input flows to an XML parser |
| `mustql/remote-to-redirect` | Input flows to a redirect target |
| `mustql/insecure-crypto` | Weak hash or cipher APIs such as MD5 or SHA-1 |
| `mustql/insecure-tls` | TLS verification disabled |
| `mustql/unguarded-code-sink` | Code sink in a function with no modeled guard |
| `mustql/missing-authz` | HTTP route handler reaches a sink with no modeled guard |
| `mustql/unpinned-action` | GitHub Action used without a commit SHA or version tag |
| `mustql/curl-pipe-shell` | Download piped into a shell in a workflow, script, or Dockerfile |
| `mustql/privileged-container` | Container started or built with privileged mode |
| `mustql/docker-root-user` | Dockerfile sets `USER root` |
| `mustql/public-exposure` | Public ACL, open CIDR, or public container port |
| `mustql/django-mark-safe` | Untrusted HTML reaches Django `mark_safe` |
| `mustql/flask-ssti` | Request data reaches Flask `render_template_string` |
| `mustql/express-send` | Request data reaches Express `res.send` or `res.write` |
| `mustql/spring-jdbc` | Request data reaches a Spring JDBC query |
| `mustql/aspnet-sql` | Request data reaches `SqlCommand` |
| `mustql/rails-html-safe` | Request data reaches Rails `html_safe` or `raw` |
| `mustql/laravel-raw-sql` | Request data reaches Laravel raw SQL |
| `mustql/k8s-privileged` | Kubernetes or Helm enables privileged mode or host networking |
| `mustql/cloud-public` | CloudFormation, Bicep, Ansible, Kubernetes, or Helm exposes a public range |
| `mustql/ansible-shell` | Ansible runs a shell or command task |
| `mustql/jwt-decode` | JWT decode call that needs signature verification |

```bash
mustql packs
mustql packs security
mustql scan --pack security --format sarif
```

Pack queries are ordinary MustQL. You can copy one and run it with `mustql query`.

## Repo packs

Put team queries in `.mustql/packs/<name>/` or `mustql-packs/`:

```bash
mustql packs --path .
mustql scan --pack local
mustql scan --pack myteam
```

`local` runs every repo pack. A named repo pack wins over a built-in pack with the same name.
