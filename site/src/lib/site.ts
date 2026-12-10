export const PROD_HOSTNAME = "offrig.dev";

export function isProdSite(site: URL | undefined): boolean {
  return site?.hostname === PROD_HOSTNAME;
}
