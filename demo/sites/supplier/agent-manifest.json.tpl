{
  "brand": "%%NAME%% Assistant",
  "networks": [
    {
      "name": "%%NETWORK%%",
      "front_man": "supplier_desk",
      "hocon": "./%%NETWORK%%.network.json",
      "description": "Ask about our 100% cacao paste: price per kg, order limits and delivery.",
      "tags": [
        "agentified-website",
        "post-quantum"
      ],
      "sample_queries": [
        "What does 12 kg of cacao paste cost, delivered to Cayo Lumen?",
        "What is the smallest order you take?",
        "Can I pay here in the chat?"
      ]
    }
  ],
  "llm_router": {
    "base_url": "https://api.otari.ai/api/v1",
    "mock": false,
    "byok_router": "https://api.otari.ai/api/v1"
  },
  "allowed_peers": [],
  "peer_policy": {
    "mode": "closed",
    "deny_origins": [],
    "note": "Local agents and the shared offer read only."
  },
  "agent_mcp": {
    "protocol": "nsdeploy-agent-mcp/v1",
    "network": "%%NETWORK%%",
    "front_man": "supplier_desk",
    "available": false,
    "reason": "This is a static bundle; a public MCP facade requires an application host."
  },
  "theme": {
    "primary": "%%COLOR%%"
  },
  "linking": {
    "protocol": "nsdeploy-link/v1",
    "exports": [
      {
        "network": "%%NETWORK%%",
        "front_man": "supplier_desk",
        "aliases": [
          "%%NETWORK%%",
          "supplier_desk"
        ],
        "url": "%%NETWORK%%"
      }
    ],
    "imports": [],
    "link_updates": {
      "mode": "browser-local"
    }
  },
  "deployment": {
    "mode": "static",
    "self_contained_runtime": true,
    "browser_mock": false,
    "direct_byok": true,
    "direct_mcp_requires_cors": true,
    "public_mcp_facade": false
  },
  "actions": {
    "version": 1,
    "module": "./site-actions.js",
    "bridge": "./bridge/action-bridge.html",
    "agentTools": [
      "get_offer"
    ]
  },
  "pq_trust": {
    "version": 1,
    "card": "./.well-known/pq-agent-card.json",
    "policy": {
      "require": "pq-hybrid",
      "on_missing_card": "refuse",
      "reverify": "every-call"
    },
    "peers": {}
  }
}
