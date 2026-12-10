{{- define "incident-platform.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "incident-platform.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "incident-platform.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "incident-platform.labels" -}}
helm.sh/chart: {{ include "incident-platform.chart" . }}
app.kubernetes.io/name: {{ include "incident-platform.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app: {{ include "incident-platform.name" . }}
{{- end -}}

{{- define "incident-platform.selectorLabels" -}}
app.kubernetes.io/name: {{ include "incident-platform.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app: {{ include "incident-platform.name" . }}
{{- end -}}

{{- define "incident-platform.namespace" -}}
{{- default .Release.Namespace .Values.namespace.name -}}
{{- end -}}

{{- define "incident-platform.secretName" -}}
{{- if .Values.secrets.existingSecret -}}
{{- .Values.secrets.existingSecret -}}
{{- else -}}
{{- printf "%s-secrets" (include "incident-platform.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "incident-platform.pvcName" -}}
{{- if .Values.persistence.existingClaim -}}
{{- .Values.persistence.existingClaim -}}
{{- else -}}
{{- printf "%s-data" (include "incident-platform.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "incident-platform.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "incident-platform.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}
