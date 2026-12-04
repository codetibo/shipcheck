// Intentional vulnerability: raw HTML from a request body.
export function Bio({ req }: { req: { body: { bio: string } } }) {
  const bio = req.body.bio;
  return <div dangerouslySetInnerHTML={{ __html: bio }} />;
}
