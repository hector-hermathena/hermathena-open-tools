targetScope = 'resourceGroup'

@description('Log Analytics workspace name that hosts Microsoft Sentinel.')
param workspaceName string

@description('When false, deploy the scheduled rules disabled.')
param enabled bool = false

@description('Scheduled rule run frequency as an ISO 8601 duration.')
param ruleFrequency string = 'PT1H'

@description('Scheduled rule lookback as an ISO 8601 duration.')
param rulePeriod string = 'PT1H'

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

resource rule01 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-01-sp-credentials')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-01-sp-credentials'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-01-sp-credentials.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../identity/ARTEX-M365-01-sp-credentials.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}

resource rule02 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-02-app-consent-role')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-02-app-consent-role'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-02-app-consent-role.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../identity/ARTEX-M365-02-app-consent-role.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}

resource rule03 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-03-privileged-role')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-03-privileged-role'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-03-privileged-role.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../identity/ARTEX-M365-03-privileged-role.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}

resource rule04 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-04-ca-authmethods')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-04-ca-authmethods'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-04-ca-authmethods.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../identity/ARTEX-M365-04-ca-authmethods.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}

resource rule05 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-05-password-reset-burst')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-05-password-reset-burst'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-05-password-reset-burst.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../identity/ARTEX-M365-05-password-reset-burst.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}

resource rule06 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-06-user-creation-burst')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-06-user-creation-burst'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-06-user-creation-burst.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../identity/ARTEX-M365-06-user-creation-burst.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}

resource rule07 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-07-artex-accounts')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-07-artex-accounts'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-07-artex-accounts.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../identity/ARTEX-M365-07-artex-accounts.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}

resource rule08 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-08-mailbox-recon')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-08-mailbox-recon'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-08-mailbox-recon.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../identity/ARTEX-M365-08-mailbox-recon.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}

resource rule09 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-09-mass-file-access')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-09-mass-file-access'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-09-mass-file-access.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../identity/ARTEX-M365-09-mass-file-access.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}

resource rule10 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-10-logon-spray-ioc')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-10-logon-spray-ioc'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-10-logon-spray-ioc.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../identity/ARTEX-M365-10-logon-spray-ioc.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}

resource ruleE01 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-E01-kerberoast-tooling')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-E01-kerberoast-tooling'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-E01-kerberoast-tooling.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../section-e/ARTEX-M365-E01-kerberoast-tooling.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}

resource ruleE02 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-E02-ad-recon-tooling')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-E02-ad-recon-tooling'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-E02-ad-recon-tooling.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../section-e/ARTEX-M365-E02-ad-recon-tooling.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}

// Header: Low under 20 events, High at 20 or more. A scheduled rule has one severity; High matches the upper threshold.
resource ruleE03 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-E03-scripted-ldap')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-E03-scripted-ldap'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-E03-scripted-ldap.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../section-e/ARTEX-M365-E03-scripted-ldap.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}

resource ruleE04 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-E04-dcsync-tooling')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-E04-dcsync-tooling'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-E04-dcsync-tooling.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../section-e/ARTEX-M365-E04-dcsync-tooling.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}

resource ruleE05 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-E05-laps-tooling')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-E05-laps-tooling'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-E05-laps-tooling.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../section-e/ARTEX-M365-E05-laps-tooling.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}

resource ruleE06 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-E06-adcs-esc1-tooling')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-E06-adcs-esc1-tooling'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-E06-adcs-esc1-tooling.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../section-e/ARTEX-M365-E06-adcs-esc1-tooling.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}

resource ruleE07 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-E07-webhook-site')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-E07-webhook-site'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-E07-webhook-site.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../section-e/ARTEX-M365-E07-webhook-site.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}

resource ruleE08 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-E08-tunnel-tools')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-E08-tunnel-tools'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-E08-tunnel-tools.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../section-e/ARTEX-M365-E08-tunnel-tools.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}

resource ruleE09 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-E09-artex-markers')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-E09-artex-markers'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-E09-artex-markers.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../section-e/ARTEX-M365-E09-artex-markers.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}

resource ruleE10 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-E10-mysql-log-poison')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-E10-mysql-log-poison'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-E10-mysql-log-poison.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../section-e/ARTEX-M365-E10-mysql-log-poison.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}

resource ruleE11 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-E11-tor-console-ports')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-E11-tor-console-ports'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-E11-tor-console-ports.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../section-e/ARTEX-M365-E11-tor-console-ports.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}

resource ruleE12 'Microsoft.SecurityInsights/alertRules@2024-03-01' = {
  name: guid('artex-m365', 'ARTEX-M365-E12-webshell-writes')
  scope: workspace
  kind: 'Scheduled'
  properties: {
    displayName: 'ARTEX-M365-E12-webshell-writes'
    description: 'ARTEX Microsoft 365 scheduled analytics rule ARTEX-M365-E12-webshell-writes.'
    severity: 'High'
    enabled: enabled
    query: loadTextContent('../../section-e/ARTEX-M365-E12-webshell-writes.kql')
    queryFrequency: ruleFrequency
    queryPeriod: rulePeriod
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    suppressionDuration: ruleFrequency
    suppressionEnabled: false
  }
}
