export interface HeadlessConfig {
  brandName: string;
  serverUrl: string;
  defaultTheme: string;
}

export const APP_CONFIG: HeadlessConfig = {
  brandName: "__STENTOR_BRAND__",
  serverUrl: "__STENTOR_SERVER_URL__",
  defaultTheme: "__STENTOR_THEME__",
};
