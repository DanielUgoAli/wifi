import scapy.all as scapy
import ipaddress
import pywifi
import time

from tqdm import tqdm
from manuf import manuf




def scan(ip_addr: str):
    """Returns ipaddresses of connected devices on a LAN"""
    address = ipaddress.IPv4Network(ip_addr, strict=False)
    hosts = list(address.hosts())  # So tqdm can get the length
    parser = manuf.MacParser()
    try:
        for ip in tqdm(hosts, desc="Scanning"):
            arp_req = scapy.ARP(pdst=str(ip))
            broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
            arp_req_broadcast = broadcast / arp_req
            answered, _ = scapy.srp(arp_req_broadcast, timeout=1, verbose=0)
            for sent, received in answered:
                manu = parser.get_manuf(received.hwsrc)
                tqdm.write(f"IP: {received.psrc} | MAC: {received.hwsrc} | Manufacturer: {manu}")  # Keeps progress bar clean
    except Exception as e:
        return f"Error: {e}"



def scan_wifi_v1():
    try:
        wifi = pywifi.PyWiFi()
        iface = wifi.interfaces()[0]

        iface.scan()
        time.sleep(2)

        nets = {}
        for network in iface.scan_results():
            # Store info 
            nets[network.bssid] = {
                'ssid': network.ssid,
                'rssi': network.signal,
                'channel': network.channel,
                'raw_rssi_values': [network.signal] # For kalman
            }

        return nets
    except Exception as e:
        print(f"Error scanning: {e}")




def list_wifi_interfaces():
    """
    Return list of (index, name) tuples for available Wi-Fi interfaces.
    """
    wifi = pywifi.PyWiFi()
    ifaces = wifi.interfaces()
    return [(i, iface.name()) for i, iface in enumerate(ifaces)]


def _get_interface(index: int | None = None, name: str | None = None):
    wifi = pywifi.PyWiFi()
    ifaces = wifi.interfaces()
    if not ifaces:
        raise RuntimeError("No wireless interface found")
    if index is not None:
        if index < 0 or index >= len(ifaces):
            raise ValueError(f"Interface index {index} out of range (0..{len(ifaces)-1})")
        return ifaces[index]
    if name is not None:
        for iface in ifaces:
            if iface.name() == name or name.lower() in iface.name().lower():
                return iface
        raise ValueError(f"No interface matching name '{name}'")
    return ifaces[0]




class KalmanFilter1D:
    def __init__(self, process_var=1.5, meas_var=6.0, initial=None):
        self.q = process_var
        self.r = meas_var
        self.x = initial
        self.p = 1_000.0 if initial is None else 1.0

    def update(self, z):
        if self.x is None:
            self.x = z
            return self.x
        # Predict
        self.p += self.q
        # Update
        k = self.p / (self.p + self.r)
        self.x += k * (z - self.x)
        self.p = (1 - k) * self.p
        return self.x




def scan_wifi(duration: int = 3, interval: int = 1.5, filter = KalmanFilter1D):
    iface = _get_interface()
    nets = {}
    filters = {}

    for _ in range(duration):
        try:
            iface.scan()
        except Exception as e:
            raise RuntimeError(f"Scan failed: {e}")
        time.sleep(interval)

        try:
            results = iface.scan_results()
        except Exception as e:
            raise RuntimeError(f"Retrieving scan results failed: {e}")
        
        for network in results:
            bssid = network.bssid
            ssid = network.ssid
            rssi = network.signal # pywifi uses dBm negative most of the time
            ch = getattr(network, "channel", None)

            if bssid not in nets:
                nets[bssid] = {
                    "bssid": bssid,
                    "ssid": ssid,
                    "channel": ch,
                    "rssi": rssi,
                    "rssi_raw_samples": [rssi],
                    "auth": getattr(network, "auth", None),
                    "akm": getattr(network, "akm", None),
                    "cipher": getattr(network, "cipher", None)
                }
                if filter:
                    filters[bssid] = filter(initial=rssi)
                    nets[bssid]["rssi_kalman"] = rssi
            else:
                nets[bssid]["rssi_raw_samples"].append(rssi)
                # Keep latest instantenous (max strength)
                if rssi > nets[bssid]["rssi"]:
                    nets[bssid]["rssi"] = rssi
                if filter:
                    kf = filters[bssid]
                    smoothed = kf.update(rssi)
                    nets[bssid]["rssi_kalman"] = round(smoothed, 2)

    # compute the average RSSI for info
    for bssid, data in nets.items():
        samples = data["rssi_raw_samples"]
        data["rssi_avg"] = round(sum(samples) / len(samples), 2)
        data["sample_count"] = len(samples)

    # Sort by strongest (higher / closer to 0)
    sorted_nets = sorted(nets.values(), key=lambda d: d["rssi_avg"], reverse=True)
    return sorted_nets
 



def run():
    try:
        print(list_wifi_interfaces())
        networks = scan_wifi(duration=4, interval=1.2)
        if not networks:
            print("No networks detected. Ensure Wi-Fi is enabled.")
        for n in networks:
            line = f"{n['ssid'] or '<hidden>'} \t| {n['bssid']} \t| ch {n['channel']} \t| avg {n['rssi_avg']} dBm"
            if 'rssi_kalman' in n:
                line += f" | kal {n['rssi_kalman']} dBm"
            line += f" | samples {n['sample_count']}"
            print(line)
    except Exception as e:
        print(f"Error scanning: {e}")




## Tesing Purposes
if __name__ == "__main__":
    run()
