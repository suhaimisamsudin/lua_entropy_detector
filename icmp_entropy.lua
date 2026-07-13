-- 1. DEFINE PROTOCOL & FIELDS
local entropy_proto = Proto("ICMPEntropy", "ICMP Payload Entropy Analyzer")
local f_entropy = ProtoField.float("icmp_entropy.val", "Payload Shannon Entropy")
local f_alert   = ProtoField.string("icmp_entropy.alert", "Security Threat Alert")

entropy_proto.fields = { f_entropy, f_alert }

-- Fetch native Wireshark ICMP data payload field
local icmp_data_extractor = Field.new("icmp.data")

-- 2. SHANNON ENTROPY MATHEMATICAL FUNCTION
local function calculate_entropy(bytes_str)
    local len = string.len(bytes_str)
    if len == 0 then return 0 end

    -- Count occurrences of each byte value (0-255)
    local counts = {}
    for i = 1, len do
        local byte = string.byte(bytes_str, i)
        counts[byte] = (counts[byte] or 0) + 1
    end

    -- Apply Shannon Entropy formula: H = -sum(P(x) * log2(P(x)))
    local entropy = 0
    for _, count in pairs(counts) do
        local p = count / len
        entropy = entropy - (p * (math.log(p) / math.log(2)))
    end
    return entropy
end

-- 3. THE ANALYTICS DISSECTOR ENGINE
function entropy_proto.dissector(buffer, pinfo, tree)
    local icmp_data = icmp_data_extractor()
    if not icmp_data then return end

    -- Convert the raw Wireshark TVB bytes into a Lua string
    local raw_bytes = icmp_data.value:tvb()():raw()
    local entropy_score = calculate_entropy(raw_bytes)

    -- Inject the calculated score directly into Wireshark's UI
    local subtree = tree:add(entropy_proto, buffer(), "ICMP Entropy Analytics")
    subtree:add(f_entropy, entropy_score)

    -- CRITICAL THRESHOLD CHECK --
    -- Standard pings rarely exceed an entropy of 4.5. 
    -- Encrypted exfiltration data typically pushes past 5.5+.
    if entropy_score > 5.0 then
        pinfo.cols.protocol = "⚠️ EXFIL"
        pinfo.cols.info = string.format("ALERT: High Entropy Covert Channel Detected! (Score: %.2f)", entropy_score)
        
        local alert_item = subtree:add(f_alert, "CRITICAL: Encrypted data suspected inside ICMP payload!")
        alert_item:add_expert_info(expert.group.SECURITY, expert.severity.WARN, "High Data Randomness Detected")
    end
end

-- Register globally to evaluate all traffic
register_postdissector(entropy_proto)

