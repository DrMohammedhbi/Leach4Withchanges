import inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator;
import inet.node.inet.INetworkNode;
import inet.node.inet.SensorNode;
import inet.physicallayer.contract.packetlevel.IRadioMedium;
import inet.visualizer.contract.IIntegratedVisualizer;
import inet.environment.common.PhysicalEnvironment;

network SimpleNet
{
    parameters:
        int numNodes;
        @display("bgb=2000,2000,,,3;bgg=100,1;bgu=m");
        @figure[title](type=label; pos=0,-1; anchor=sw; color=darkblue);

        @statistic[residualEnergyCapacity](source="energyStorage"; record=count);

        @signal[subIntervalTot](type="int");
        @statistic[rounds](title="num of rounds"; source="subIntervalTot"; record=vector?,counts?);

//        @figure[rcvdPkText](type=indicatorText; pos=380,20; anchor=w; font=,18; textFormat="packets received: %g"; initialValue=0);
//        @statistic[packetReceived](source=host2.app[0].packetReceived; record=figure(count); targetFigure=rcvdPkText);

    submodules:
        visualizer: <default("IntegratedCanvasVisualizer")> like IIntegratedVisualizer if hasVisualizer() {
            @display("p=50.519245,44.204338");
        }
        configurator: Ipv4NetworkConfigurator {
            @display("p=50.519245,239.96642");
        }
        radioMedium: <default("UnitDiskRadioMedium")> like IRadioMedium {
            @display("p=50.519245,446.25333");
        }
        physicalEnvironment: PhysicalEnvironment {
            @display("p=51.128,639.1");
        }
        host[numNodes]: <default("WirelessHost")> like INetworkNode {
            @display("i=misc/sensor2;p=991.4402,522.0322");
        }
        baseStation: <default("WirelessHost")> like INetworkNode {
            @display("p=957.7607,917.7663;i=misc/sensorgateway");
        }

}
