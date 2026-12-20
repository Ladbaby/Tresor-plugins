"use strict";
module.exports = {
  prepare: function (input) {
    if (!input.bindings || !input.bindings.local || !input.bindings.local.binding_id) {
      throw new Error("TresorBot bridge requires its local service binding");
    }
    const payload = {
      binding_id: input.bindings.local.binding_id,
      routing: input.routing,
      execution: input.execution,
      request: input.request,
      body: input.body
    };
    // The conversation this turn belongs to. Sun stores a conversation's chosen
    // agent runtime against it, so a conversation can elect its own runtime.
    // Optional: a gateway that sends none simply cannot pin a conversation.
    if (input.conversation) {
      payload.conversation = input.conversation;
    }
    return {
      service: "local",
      operation: "prepare",
      payload: payload
    };
  },
  prepared: function (input) {
    if (!input.result || !input.result.decision) {
      throw new Error("Sun returned no bridge decision");
    }
    return input.result.decision;
  }
};
