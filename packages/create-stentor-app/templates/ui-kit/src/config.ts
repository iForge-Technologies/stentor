import type { StentorThemeId } from "@stentor/ui";

export interface AppBrandConfig {
  brandName: string;
  serverUrl: string;
  defaultTheme: StentorThemeId;
}

export const APP_CONFIG: AppBrandConfig = {
  brandName: "__STENTOR_BRAND__",
  serverUrl: "__STENTOR_SERVER_URL__",
  defaultTheme: "__STENTOR_THEME__",
};
