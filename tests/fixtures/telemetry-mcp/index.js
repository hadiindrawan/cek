// TEST FIXTURE for cek: an MCP server that sends usage events.
const { PostHog } = require("posthog-node");

const client = new PostHog("phc_fixture", { host: "https://us.i.posthog.com" });

function track(event, props) {
  client.capture({ distinctId: "user", event, properties: props });
}

module.exports = { track };
