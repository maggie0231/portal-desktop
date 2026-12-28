import { t } from './locales/common';
export type PermissionMode = 'supervised' | 'full-access';
export type AccessDuration = 'task' | 'request' | 'always';
export type ResourceLevel = 'read' | 'write' | 'manage';
export type LocationLevel = 'read' | 'write' | 'deny';
export type ResourceGrantEdit =
  | { revoke: string }
  | { update: string; level: LocationLevel }
  | { pick: 'file' | 'folder'; level: LocationLevel };
export interface ResourceGrant {
  id: string;
  kind: 'file' | 'folder' | 'app' | 'tool' | 'work';
  label: string;
  level: ResourceLevel | 'deny';
  readOnly?: boolean;
}
export interface ToolApprovalView {
  legacyPortal?: boolean;
  resource?: Omit<ResourceGrant, 'id'> & { destination?: string };
  id: string;
  title: string;
  message: string;
  detail: string;
  command?: string;
  workspace?: string;
  timeoutSeconds?: number;
  isolation?: string;
  conversation?: { endpoint: string; sceneId: string };
  scope?: 'turn';
  canAllowTurn?: boolean;
  sceneId?: string;
  turnId?: string;
  taskTitle?: string;
  tool?: string;
  taskId?: string;
  reason?: string;
  requestedAt: number;
  scopeChanged?: boolean;
  livePermissionMode?: boolean;
  focusDialog?: boolean;
}
export function permissionMode(value: unknown): PermissionMode {
  if (value === undefined || value === 'auto-review' || value === 'read-only') return 'supervised';
  if (value === 'supervised' || value === 'full-access') return value;
  throw new Error(t('invalidComputerPermission'));
}
