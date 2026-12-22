export type ServerType = 'nginx' | 'caddy';

export type RuleId = 'NH001' | 'NH002' | 'NH003' | 'NH004' | 'NH005' | 'NH006';

export type RuleSeverity = 'Error' | 'Warning' | 'Info';

export type RuleConfig = Record<RuleId, boolean>;

export const DEFAULT_RULE_CONFIG: RuleConfig = {
  NH001: true,
  NH002: true,
  NH003: true,
  NH004: true,
  NH005: true,
  NH006: true,
};

export interface AuditFinding {
  code: RuleId;
  severity: RuleSeverity;
  message: string;
  line: number;
  startCol: number;
  endCol: number;
}
