/** The settings of the service, from the environment. */
function required(name: string) {
  const value = process.env[name]
  if (!value) throw new Error(`${name} is not set`)
  return value
}

export const config = {
  port: Number(process.env.PORT ?? 3000),
  publicUrl: required('PUBLIC_URL'),
  portalUrl: required('PORTAL_URL'),
  documentFolder: required('DOCUMENT_FOLDER'),
  linkKey: required('LINK_KEY'),
}
