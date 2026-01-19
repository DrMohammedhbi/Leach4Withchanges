import sys
import pandas as pd

if sys.argv[1] == '--help':
    print('This script is used to process data accumulated during simulation as well generate nessasary features that are used in nodes classisfication')

log_dt = pd.read_csv('eventLog.csv')
lable_dt = pd.read_csv('attackers.csv')
pos_dt = pd.read_csv('nodePos.csv')

charge_summary = log_dt.groupby("Node")["Charge"].agg(Initicial_Charge="first", Resudial_Charge="last").reset_index()
charge_summary["Energy_Consumed"] = charge_summary["Initicial_Charge"] - charge_summary["Resudial_Charge"]

# Initialize counters for each node
packet_stats = log_dt.groupby("Node").apply(lambda group: pd.Series({
    "BS_dataPkt": ((group["Packet"] == "ADATA") & (group["Type"] == "SENT")).sum(),
    "CH_broadcast": ((group["Packet"] == "CTRL") & (group["Type"] == "SENT")).sum(),
    "NCH_ctrPktReceived": ((group["Packet"] == "CTRL") & (group["Type"] == "REC")).sum(),
    "NCH_ackPktSent": ((group["Packet"] == "ACK") & (group["Type"] == "SENT")).sum(),
    "NCH_dataPktSent": ((group["Packet"] == "DATA") & (group["Type"] == "SENT")).sum(),
    "CH_dataPktAcc": ((group["Packet"] == "DATA") & (group["Type"] == "REC")).sum(),
})).reset_index()

tmp = ''
data = pos_dt.merge(packet_stats.merge(charge_summary,on='Node'),on='Node').drop(columns='weight')
if len(sys.argv) > 2:
    if sys.argv[2] == '-l' or sys.argv[2] == '--labeled' :
        data = data.merge(lable_dt,on='Node')
        data['Label'] = data['Label'].astype('category')
        tmp=tmp+'_labeled'

data['ack_data_pktSent_to_ctrlPktRec'] = (data["NCH_ackPktSent"] / data["NCH_ctrPktReceived"]) + (data["NCH_dataPktSent"] / data["NCH_ctrPktReceived"])

data["CH_to_BS_Ratio"] = data["CH_dataPktAcc"] / (data["BS_dataPkt"] + 1e-6)

# data = data.drop(columns=data.loc[:, 'BS_dataPkt':'CH_dataPktAcc'].columns)

data.to_csv('res'+'/'+'data_'+'seed_'+sys.argv[1]+tmp+'.csv',index=False)