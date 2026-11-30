Invoke-Case M1-offset-shift 'fragmentOffset = fragmentWord >> 3;' 'fragmentOffset = fragmentWord >> 6;' 'Fragment Offset copy'
Invoke-Case M2-4884-octet 'type is 3 or 11 or 12 ? message[5] * 4' 'type is 3 or 11 or 12 ? message[6] * 4' 'RFC 4884 attribute'
Invoke-Case M3-ptb-plus-20 'Math.Min((long)reported + 20,' 'Math.Min((long)reported,' 'Packet Too Big 1420'
Invoke-Case M4-te-code 'case 3: shape = new Shape(11, code, true, -1, 0, false, guaranteed); return true;' 'case 3: shape = new Shape(11, 0, true, -1, 0, false, guaranteed); return true;' 'Time Exceeded code unchanged'
Invoke-Case M5-hop-undone 'result[8] = hopLimit;' 'result[8] = (byte)(hopLimit + 1);' 'Hop Limit decremented by the translator'
Invoke-Case M6-figure3-8 '            8 => 7,' '            8 => 6,' 'Figure 3 octet 8 row'
Invoke-Case M7-df-boundary 'Ipv4HeaderLength + bodyLength > Ipv4DfThreshold' 'Ipv4HeaderLength + bodyLength >= Ipv4DfThreshold' 'exactly-1260 DF cleared'
Invoke-Case M8-link-local 'IPAddress.IsLoopback(address) || address.IsIPv6LinkLocal ||' 'IPAddress.IsLoopback(address) ||' 'fe80::1 source drop'
Invoke-Case M9a-v6-frag-icmp 'if (head.Fragmented)
            {
                why = "the ICMPv6 message sits behind' 'if (false)
            {
                why = "the ICMPv6 message sits behind' 'fragmented ICMPv6 refused'
Invoke-Case M9b-v4-frag-icmp 'if (head.Fragmented)
            {
                why = "the ICMPv4 message is a fragment' 'if (false)
            {
                why = "the ICMPv4 message is a fragment' 'fragmented ICMPv4 refused'
Invoke-Case M10-pseudo6-nh 'pseudo[39] = protocol;' 'pseudo[38] = protocol;' 'every v6 checksum'
Invoke-Case M11-map-swap 'mappedSource = MapOne(prefix, source);
            mappedDestination = MapOne(prefix, destination);' 'mappedSource = MapOne(prefix, destination);
            mappedDestination = MapOne(prefix, source);' 'addresses swapped: embedding + fold'
