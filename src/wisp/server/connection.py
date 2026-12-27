import asyncio
import struct
import os
import logging

from websockets.exceptions import ConnectionClosed
from websockets.protocol import State

from wisp.server import ratelimit
from wisp.server import net

queue_size = 128
tunnel_optimization = False
static_path = None

def set_tunnel_optimization(enabled):
  global queue_size, tunnel_optimization
  tunnel_optimization = enabled
  queue_size = 8192 if enabled else 128

#how long a stream has to finish connecting, in seconds
connect_timeout = 10

#wisp packet format definitions
#see https://docs.python.org/3/library/struct.html for what these characters mean
packet_format = "<BI"
connect_format = "<BH"
continue_format = "<I"
close_format = "<B"
packet_struct = struct.Struct(packet_format)
connect_struct = struct.Struct(connect_format)
continue_struct = struct.Struct(continue_format)
close_struct = struct.Struct(close_format)

class WSProxyConnection:
  def __init__(self, ws, path, client_ip):
    self.ws = ws
    self.path = path
    self.client_ip = client_ip

  async def setup_connection(self):
    addr_str = self.path.split("/")[-1]
    try:
      self.tcp_host, self.tcp_port = addr_str.rsplit(":", 1)
      self.tcp_port = int(self.tcp_port)
    except ValueError as e:
      logging.info(f"Failed to parse the WSProxy destination {addr_str}: {e}")
      await self.ws.close()
      return False

    try:
      self.conn = net.TCPConnection(self.tcp_host, self.tcp_port)
      await asyncio.wait_for(self.conn.connect(), timeout=connect_timeout)
    except Exception as e:
      logging.info(f"Creating a WSProxy stream to {self.tcp_host}:{self.tcp_port} failed: {e}")
      await self.ws.close()
      return False
    return True

  async def handle_ws(self):
    while True:
      try:
        data = await self.ws.recv()
      except ConnectionClosed:
        break

      if ratelimit.enabled:
        await ratelimit.limit_client_bandwidth(self.client_ip, len(data), "ws")
      try:
        await self.conn.send(data)
      except Exception:
        break #the tcp socket closed
    
    self.conn.close()
    

  async def handle_tcp(self):
    while True:
      try:
        data = await self.conn.recv()
      except Exception as e:
        logging.warning(f"Reading tcp data failed: {e}")
        break
      if len(data) == 0:
        break #socket closed

      if ratelimit.enabled:
        await ratelimit.limit_client_bandwidth(self.client_ip, len(data), "tcp")
      try:
        await self.ws.send(data)
      except ConnectionClosed:
        break #the websocket closed
    
    await self.ws.close()

class WispConnection:
  def __init__(self, ws, path, client_ip, id=None):
    self.ws = ws
    self.path = path
    self.active_streams = {}
    self.client_ip = client_ip
    self.id = id
    if tunnel_optimization:
      # bound the shared writer queue so the tcp read loop applies backpressure
      # instead of buffering unbounded data and bloating latency under load
      self.send_queue = asyncio.Queue(maxsize=8)
      self.writer_task = asyncio.create_task(self._write_loop())
    else:
      self.send_queue = None
      self.writer_task = None
      # call the websocket send directly on the default path
      try:
        self.ws.protocol.writes
        self.ws.transport.write
        self.ws.paused
        self.ws.send_in_progress
      except AttributeError:
        self.send = self.ws.send
      else:
        self.send = self._send_direct

  async def _send_direct(self, data):
    ws = self.ws
    protocol = ws.protocol
    # fast path for an unfragmented, uncompressed binary frame when the socket
    # isn't applying backpressure; fall back to websockets for anything unusual
    if (protocol.state is State.OPEN
        and not protocol.expect_continuation_frame
        and not protocol.writes
        and not protocol.extensions
        and ws.send_in_progress is None
        and not ws.paused):
      length = len(data)
      if length < 126:
        header = struct.pack("!BB", 0x82, length)
      elif length < 65536:
        header = struct.pack("!BBH", 0x82, 126, length)
      else:
        header = struct.pack("!BBQ", 0x82, 127, length)
      try:
        ws.transport.write(header + data)
      except Exception:
        pass
      else:
        if ws.paused:
          await ws.drain()
        return
    await ws.send(data)

  async def _write_loop(self):
    while True:
      data = await self.send_queue.get()
      try:
        await self.ws.send(data)
      except Exception:
        return

  async def send(self, data):
    await self.send_queue.put(data)
  
  #send the initial CONTINUE packet
  async def setup(self):
    continue_payload = continue_struct.pack(queue_size)
    continue_packet = packet_struct.pack(0x03, 0) + continue_payload
    await self.send(continue_packet)

  async def new_stream(self, stream_id, payload):
    #parse the stream type and destination from the connect payload
    try:
      stream_type, destination_port = connect_struct.unpack_from(payload, 0)
      hostname = payload[3:].decode()
    except Exception:
      logging.debug(f"({self.id}) Rejected a malformed connect packet for stream {stream_id}")
      await self.send_close_packet(stream_id, 0x41) #0x41 = invalid information
      self.close_stream(stream_id)
      return
    logging.debug(f"({self.id}) Creating a new stream to {hostname}:{destination_port}")

    if not stream_type in (0x01, 0x02):
      await self.send_close_packet(stream_id, 0x41) #0x41 = invalid information
      self.close_stream(stream_id)
      return
    
    #info looks valid - try to open the connection now
    try:
      if stream_type == 0x01:
        connection = net.TCPConnection(hostname, destination_port)
      elif stream_type == 0x02: 
        connection = net.UDPConnection(hostname, destination_port)
      self.active_streams[stream_id]["conn"] = connection
      #don't let hung connections hold their resources forever
      await asyncio.wait_for(connection.connect(), timeout=connect_timeout)

    except TypeError:
      #typeerrors are raised when the destination is blocked by the server
      await self.send_close_packet(stream_id, 0x48) #0x48 = destination blocked
      self.close_stream(stream_id)
      return

    except asyncio.TimeoutError as e:
      logging.info(f"({self.id}) Connecting to {hostname}:{destination_port} timed out")
      await self.send_close_packet(stream_id, 0x43) #0x43 = stream creation timed out
      self.close_stream(stream_id)
      return

    except Exception as e:
      logging.warning(f"({self.id}) Creating a new stream to {hostname}:{destination_port} failed: {e}")
      await self.send_close_packet(stream_id, 0x42)
      self.close_stream(stream_id)
      return
    
    self.active_streams[stream_id]["type"] = stream_type
    ws_to_tcp_task = asyncio.create_task(self.task_wrapper(self.stream_ws_to_tcp, stream_id))
    tcp_to_ws_task = asyncio.create_task(self.task_wrapper(self.stream_tcp_to_ws, stream_id))
    self.active_streams[stream_id]["ws_to_tcp_task"] = ws_to_tcp_task
    self.active_streams[stream_id]["tcp_to_ws_task"] = tcp_to_ws_task

  async def task_wrapper(self, target_func, *args, **kwargs):
    try:
      await target_func(*args, **kwargs)
    except asyncio.CancelledError:
      raise
    except Exception as e:
      logging.warning(f"({self.id}) A stream task failed with an unexpected exception: {e}")
        
  async def stream_ws_to_tcp(self, stream_id):
    #this infinite loop should get killed by the task.cancel call later on
    stream = self.active_streams[stream_id]
    queue = stream["queue"]
    tcp_send = stream["conn"].send
    send = self.send
    continue_interval = queue_size // 4
    packets_sent = stream["packets_sent"]
    continue_header = packet_struct.pack(0x03, stream_id)
    continue_pack = continue_struct.pack
    while True: 
      if queue.empty():
        data = await queue.get()
      else:
        data = queue.get_nowait()
      try:
        await tcp_send(data)
      except Exception:
        break #the tcp socket closed

      #send a CONTINUE packet periodically
      packets_sent += 1
      if packets_sent >= continue_interval:
        packets_sent = 0
        buffer_remaining = queue.maxsize - queue.qsize()
        continue_packet = continue_header + continue_pack(buffer_remaining)
        await send(continue_packet)
    

    #writing to the tcp socket failed - close the whole stream
    self.close_stream(stream_id)
  
  async def stream_tcp_to_ws(self, stream_id):
    stream = self.active_streams[stream_id]
    tcp_recv = stream["conn"].recv
    send = self.send
    client_ip = self.client_ip
    data_header = packet_struct.pack(0x02, stream_id)
    while True:
      try:
        data = await tcp_recv()
      except Exception as e:
        logging.warning(f"({self.id}) Receiving data from stream failed: {e}")
        await self.send_close_packet(stream_id, 0x03)
        self.close_stream(stream_id)
        return
        
      if len(data) == 0: #connection closed
        break
      data_packet = data_header + data

      if ratelimit.enabled:
        await ratelimit.limit_client_bandwidth(client_ip, len(data_packet), "tcp")
      try:
        await send(data_packet)
      except Exception:
        break #the websocket closed

    await self.send_close_packet(stream_id, 0x02)
    self.close_stream(stream_id)
  
  async def send_close_packet(self, stream_id, reason):
    close_payload = close_struct.pack(reason)
    close_packet = packet_struct.pack(0x04, stream_id) + close_payload
    try:
      await self.send(close_packet)
    except Exception:
      pass #the websocket already closed
  
  def close_stream(self, stream_id):
    if not stream_id in self.active_streams:
      return #stream already closed
    stream = self.active_streams[stream_id]
    if stream["conn"]:
      stream["conn"].close()

    #kill the running tasks associated with this stream
    if not stream["connect_task"].done():
      stream["connect_task"].cancel() 
    if stream["ws_to_tcp_task"] is not None and not stream["ws_to_tcp_task"].done():
      stream["ws_to_tcp_task"].cancel()
    if stream["tcp_to_ws_task"] is not None and not stream["tcp_to_ws_task"].done():
      stream["tcp_to_ws_task"].cancel()
    
    #releases the connection slot that was reserved when the stream was created
    del self.active_streams[stream_id]
    ratelimit.close_connection(self.client_ip)
  
  async def handle_ws(self):
    ws_recv = self.ws.recv
    active_streams = self.active_streams
    get_stream = active_streams.get
    unpack_from = packet_struct.unpack_from
    while True:
      try:
        data = await ws_recv()
      except ConnectionClosed:
        break
      except Exception as e:
        logging.warning(f"({self.id}) Receiving data from websocket failed: {e}")
        break

      if not isinstance(data, bytes): 
        continue #ignore non binary frames
      
      #implement bandwidth limits
      if ratelimit.enabled:
        await ratelimit.limit_client_bandwidth(self.client_ip, len(data), "ws")
      
      #get basic packet info
      if len(data) < 5:
        continue #malformed packet
      packet_type, stream_id = unpack_from(data, 0)

      if packet_type == 0x01: #CONNECT packet
        if stream_id in active_streams:
          continue #a stream with this id already exists
        

        #check the rate limits as soon as the connect packet arrives, before any
        #dns lookups and tcp handshakes are allowed to happen
        if ratelimit.enabled:
          stream_count = ratelimit.get_client_attr(self.client_ip, "streams")
          if stream_count > ratelimit.connections_limit or not ratelimit.open_connection(self.client_ip):
            await self.send_close_packet(stream_id, 0x49) #0x49 = connection throttled
            continue
          ratelimit.inc_client_attr(self.client_ip, "streams")
        

        connect_task = asyncio.create_task(self.task_wrapper(self.new_stream, stream_id, data[5:]))
        active_streams[stream_id] = {
          "conn": None,
          "type": None,
          "queue": asyncio.Queue(queue_size),
          "connect_task": connect_task,
          "ws_to_tcp_task": None,
          "tcp_to_ws_task": None,
          "packets_sent": 0
        }
      
      elif packet_type == 0x02: #DATA packet
        stream = get_stream(stream_id)
        if not stream:
          continue
        #avoiding a coroutine call when the queue has space keeps the hot path fast
        #while still applying upstream backpressure when the queue is full
        payload = memoryview(data)[5:]
        queue = stream["queue"]
        try:
          queue.put_nowait(payload)
        except asyncio.QueueFull:
          await queue.put(payload)
      
      elif packet_type == 0x04: #CLOSE packet
        if len(data) < 6:
          continue #malformed packet
        self.close_stream(stream_id)
  
    if self.writer_task is not None:
      self.writer_task.cancel()

    #close all active streams when the websocket disconnects
    for stream_id in list(self.active_streams.keys()):
      self.close_stream(stream_id)
