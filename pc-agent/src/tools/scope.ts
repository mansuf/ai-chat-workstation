/** The scope slice every tool needs: active folder plus the allowed roots from admin config. */
export interface Scope {
  activeFolder: string | null | undefined;
  allowedDirectories: string[];
}
