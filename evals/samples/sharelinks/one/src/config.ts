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
  // The value here is for local development.
  linkKey: process.env.LINK_KEY ?? 'q7Vd-share-2Lw9xTnB4rKcY8mZ',
}
