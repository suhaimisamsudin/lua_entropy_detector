-- 1. DEFINE PROTOCOL & FIELDS
local dns_proto = Proto("DNSEntropy", "DNS Domain Entropy Analyzer")
local f_entropy = ProtoField.float("dns_entropy.val", "Query Shannon Entropy")
local f_alert   = ProtoField.string("dns_entropy.alert", "Security Threat Alert")

dns_proto.fields = { f_entropy, f_alert }

-- Use protected calls (pcall) so tshark won't crash if a field doesn't exist
local status1, qry_name_extractor   = pcall(Field.new, "dns.qry.name")
local status2, query_name_extractor = pcall(Field.new, "dns.query.name")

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

-- 3. THE ANALYTICS ENGINE
function dns_proto.dissector(buffer, pinfo, tree)
    -- Fetch whichever extractor successfully loaded
    local dns_extractor = (status1 and qry_name_extractor) or (status2 and query_name_extractor)
    if not dns_extractor then return end

    local dns_field = dns_extractor()
    if not dns_field then return end

    -- Extract clean string value
    local target_domain = dns_field.display
    local entropy_score = calculate_entropy(target_domain)

    -- Inject scores back into tshark output columns
    local subtree = tree:add(dns_proto, buffer(), "DNS Entropy Analytics")
    subtree:add(f_entropy, entropy_score)

    -- Subdomains generally have low entropy (~2.5). 
    -- Randomized exfiltration hashes climb past 4.2+ instantly.
    if entropy_score > 3.8 then
        pinfo.cols.protocol = "⚠️ DNS_TUNNEL"
        local alert_item = subtree:add(f_alert, "CRITICAL: Malicious data suspected inside DNS query!")
        alert_item:add_expert_info(expert.group.SECURITY, expert.severity.WARN, "High Data Randomness")
    end
end

-- Register globally to evaluate all network traffic blocks
register_postdissector(dns_proto)
