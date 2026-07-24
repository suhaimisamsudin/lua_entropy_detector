-- 1. DEFINE PROTOCOL & FIELDS
local entropy_proto = Proto("HttpEntropy", "HTTP User-Agent Entropy Analyzer")
local f_entropy = ProtoField.float("http_entropy.val", "Payload Shannon Entropy")
local f_alert   = ProtoField.string("http_entropy.alert", "Security Threat Alert")

entropy_proto.fields = { f_entropy, f_alert }

local status, user_agent_extractor = pcall(Field.new, "http.user_agent")

-- 2. SHANNON ENTROPY MATHEMATICAL FUNCTION
local function calculate_entropy(bytes_str)
    local len = string.len(bytes_str)
    if len == 0 then return 0 end

    local counts = {}
    for i = 1, len do
        local byte = string.byte(bytes_str, i)
        counts[byte] = (counts[byte] or 0) + 1
    end

    local entropy = 0
    for _, count in pairs(counts) do
        local p = count / len
        entropy = entropy - (p * (math.log(p) / math.log(2)))
    end
    return entropy
end

-- 3. THE ANALYTICS DISSECTOR ENGINE
function entropy_proto.dissector(buffer, pinfo, tree)
    if not status or not user_agent_extractor then return end

    local ua_field = user_agent_extractor()
    if not ua_field then return end

    local ua_string = ua_field.display
    local entropy_score = calculate_entropy(ua_string)

    -- Standard structural tree block
    local subtree = tree:add(entropy_proto, buffer(), "HTTP Entropy Analytics")
    subtree:add(f_entropy, entropy_score)

    if entropy_score > 3.4 then
        pinfo.cols.protocol = "⚠️ HTTP_ANOMALY"
        pinfo.cols.info = string.format("ALERT: High Entropy Covert Channel! (Score: %.2f)", entropy_score)
        
        -- Append text straight to our structural tree
        subtree:add(f_alert, "CRITICAL: Encrypted C2 data suspected inside HTTP User-Agent!")
    end
end

register_postdissector(entropy_proto)
