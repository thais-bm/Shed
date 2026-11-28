import threading

class ReplayWindow:
    """
    Proteção anti-replay com janela deslizante.

    Retorna True quando a sequência é aceita.
    Retorna False quando é duplicada ou antiga.
    """

    def __init__(self, size=64):
        if not isinstance(size, int) or size <= 0:
            raise ValueError("O tamanho da janela deve ser positivo")

        self.size = size
        self.highest = -1
        self.bitmap = 0
        self.mask = (1 << size) - 1
        self.lock = threading.Lock()

    def accept(self, sequence):
        if not isinstance(sequence, int):
            return False

        if sequence < 0:
            return False

        with self.lock:
            # Primeira mensagem
            if self.highest == -1:
                self.highest = sequence
                self.bitmap = 1
                return True

            # Mensagem mais recente: avança a janela
            if sequence > self.highest:
                shift = sequence - self.highest

                if shift >= self.size:
                    self.bitmap = 1
                else:
                    self.bitmap = (
                        (self.bitmap << shift) | 1
                    ) & self.mask

                self.highest = sequence
                return True

            # Mensagem anterior ao maior número recebido
            distance = self.highest - sequence

            # Fora da janela
            if distance >= self.size:
                return False

            bit = 1 << distance

            # Já foi recebida
            if self.bitmap & bit:
                return False

            # Ainda não foi recebida: marca como recebida
            self.bitmap |= bit
            return True
