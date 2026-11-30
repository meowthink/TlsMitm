Invoke-Case LP1-retain-snapshot '            catch (Exception) when (_hasSnapshot)
            {
                return proto == Tcp ? _tcp : _udp;
            }' '            catch (Exception) when (_hasSnapshot)
            {
                _tcp = new();
                _udp = new();
                return proto == Tcp ? _tcp : _udp;
            }' 'failed host-port refresh retains the last complete snapshot'
Invoke-Case LP2-initial-fail-closed '                throw new InvalidOperationException("the host port table is unavailable; refusing NAT port allocation", ex);' '                return Array.Empty<ushort>();' 'unavailable initial host-port table refuses allocation'
