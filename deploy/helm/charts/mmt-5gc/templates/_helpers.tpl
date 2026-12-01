{{/* Copyright (c) 2026 MakeMyTechnology. All rights reserved. */}}
{{- define "mmt5gc.labels" -}}
app.kubernetes.io/name: {{ .name }}
app.kubernetes.io/part-of: mmt-5gc
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
helm.sh/chart: {{ .root.Chart.Name }}-{{ .root.Chart.Version }}
{{- end -}}
