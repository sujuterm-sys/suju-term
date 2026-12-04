export type ProviderId =
  | 'groq'
  | 'openrouter'
  | 'cohere'
  | 'cloudflare'
  | 'pollinations';

export type RoutingProfile = 'fast' | 'code' | 'reasoning';

export type RouterMode = 'auto' | ProviderId;

export interface ProviderDefinition {
  id: ProviderId;
  name: string;
  shortName: string;
  model: string;
  codeModel?: string;
  specialty: string;
  endpointLabel: string;
  keyPlaceholder: string;
  requiresAccountId?: boolean;
  zeroKeyBuiltIn?: boolean;
}

export type ProviderKeysMap = Partial<Record<ProviderId, string>>;

export interface AiSettings {
  mode: RouterMode;
  keys: ProviderKeysMap;
  cloudflareAccountId: string;
}

export interface VfsNode {
  name: string;
  type: 'file' | 'dir';
  content?: string;
  updatedAt: number;
  children?: Record<string, VfsNode>;
}

export type OutputTone =
  | 'command'
  | 'info'
  | 'accent'
  | 'success'
  | 'warning'
  | 'error'
  | 'muted';

export interface TerminalBlock {
  id: string;
  kind:
    | 'banner'
    | 'command'
    | 'text'
    | 'ai'
    | 'code-output'
    | 'table';
  cwd?: string;
  commandText?: string;
  tone?: OutputTone;
  title?: string;
  content: string;
  isStreaming?: boolean;
  providerBadge?: string;
  failoverNotes?: string[];
  tableRows?: Array<{ label: string; value: string; tone?: OutputTone }>;
  fixAction?: {
    filename: string;
    patchedCode: string;
    applied?: boolean;
  };
  generatedFile?: {
    filename: string;
  };
  filePickerAction?: 'exiftool' | 'strings';
  timestamp: number;
}
