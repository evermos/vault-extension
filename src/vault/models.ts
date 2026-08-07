export type VaultItemType = "login" | "note";

export interface VaultUri {
  uri: string;
  match?: number;
}

export interface VaultField {
  name: string;
  value: string;
  hidden: boolean;
}

export interface OrganizationKey {
  organizationId: string;
  key: Uint8Array;
}

export interface VaultItem {
  id: string;
  type: VaultItemType;
  name: string;
  username: string;
  password: string;
  totp?: string;
  notes?: string;
  favorite: boolean;
  reprompt: boolean;
  organizationId?: string;
  folderId?: string;
  collectionIds: string[];
  fields: VaultField[];
  uris: VaultUri[];
}

export interface VaultFolder {
  id: string;
  name: string;
}

export interface VaultOrganization {
  id: string;
  name: string;
}

export interface VaultCollection {
  id: string;
  name: string;
  organizationId: string;
}

export interface VaultItemSummary {
  id: string;
  type: VaultItemType;
  name: string;
  username: string;
  favorite: boolean;
  requiresReprompt: boolean;
  editable: boolean;
  matched: boolean;
  folderId?: string;
  organizationId?: string;
  collectionIds: string[];
  uri?: string;
}

export interface VaultItemDetail extends VaultItemSummary {
  password: string;
  hasTotp: boolean;
  totp?: string;
  protected: boolean;
  notes?: string;
  fields: VaultField[];
  uris: VaultUri[];
}
