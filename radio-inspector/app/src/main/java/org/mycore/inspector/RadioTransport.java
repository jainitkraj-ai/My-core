package org.mycore.inspector;
import java.io.IOException;
/** A provisioned radio backend must implement this contract.
 * No IP, SMS or local-network fallback is permitted here.
 */
public interface RadioTransport extends AutoCloseable {
 enum State { UNAVAILABLE, READY }
 State state();
 String description();
 // Backend must authenticate destination and verify authorized routing.
 void send(byte[] encryptedFrame, String destinationBuid) throws IOException;
 @Override void close();
 static RadioTransport unavailable(){
  return new RadioTransport(){
   public State state(){return State.UNAVAILABLE;}
   public String description(){return "No authorized baseband uplink backend installed";}
   public void send(byte[] frame,String destination) throws IOException{
    throw new IOException(description());
   }
   public void close(){}
  };
 }
}
