package namespace.stedd.mifare.reader;

import namespace.stedd.data.adapter.Notify;
import namespace.stedd.data.type.ExoByte;
import namespace.stedd.data.type.ExoCollection;
import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.mifare.CmdSystem;
import namespace.stedd.mifare.MifareCmd;
import namespace.stedd.mifare.MifareReader;
import namespace.stedd.mifare.type.EmFieldMode;
import namespace.stedd.runnable.MrSandman;

import java.util.Arrays;

import static namespace.stedd.mifare.reader.ReaderCommand.*;

/**
 * Управление считывателем.
 * @author Namespace Stedd
 */
public class ReaderControl extends CmdSystem {

    /**
     * Создание центра управления считывателем.
     * @author Namespace Stedd
     * @param reader считыватель Mifare
     */
    public ReaderControl(MifareReader reader) {
        super(reader);
    }

    /**
     * Выключение микросхемы-считывателя.
     * @author Namespace Stedd
     * @return успешность выключения
     */
    public boolean mfrcOff() {
        return this.applied(MfrcOff, (byte) 0x80, (byte) 0x01);
    }

    /**
     * Гарантированное выключение микросхемы-считывателя.
     * @author Namespace Stedd
     */
    public void mfrcOffGuaranteed() {
        this.mfrcOffGuaranteed(1000);
    }

    /**
     * Гарантированное выключение микросхемы-считывателя.
     * @author Namespace Stedd
     * @param pause задержка между повторными попытками
     */
    public void mfrcOffGuaranteed(int pause) {
        while (!mfrcOff()) {
            // TODO: sleep.->.Math.max(0, pause);
            MrSandman.bringMeADream(pause);
        }
    }

    /**
     * Подача звукового сигнала.
     * @author Namespace Stedd
     * @return успех включения сигнала
     */
    public boolean sound() {
        return this.sound(1);
    }

    /**
     * Подача звукового сигнала.
     * @author Namespace Stedd
     * @param times количество звуковых импульсов.
     *              Продолжительность каждого импульса - 100 мс.
     *              Интервал между импульсами – также 100 мс.
     * @return успех включения сигнала
     */
    public boolean sound(int times) {
        return this.applied(Sound, (byte) Math.max(0, times));
    }

    /**
     * Управление светодиодом.
     * @author Namespace Stedd
     * @param postColor постоянный режим светодиода по окончании мигания
     * @return успех включения светодиода
     */
    public boolean led(LedColor postColor) {
        return this.led(LedColor.Black, 0, postColor);
    }

    /**
     * Управление светодиодом.
     * @author Namespace Stedd
     * @param blinkColor цвет мигания
     * @param blinkCount количество миганий, если 0 – не мигать
     * @param postColor постоянный режим светодиода по окончании мигания
     * @return успех включения светодиода
     */
    public boolean led(LedColor blinkColor, int blinkCount, LedColor postColor) {
        if (blinkColor == null || postColor == null) {
            return false;
        }
        return this.applied(
                Led,
                blinkColor.toByte(),
                (byte) blinkCount,
                postColor.toByte()
        );
    }

    /**
     * Выключение светодиода.
     * @author Namespace Stedd
     * @return успех выключения светодиода
     */
    public boolean ledOff() {
        return this.led(LedColor.Black, 0, LedColor.Black);
    }

    /**
     * Выдача состояния считывателя.
     * @author Namespace Stedd
     * @return состояние считывателя
     */
    public ReaderState getState() {
        byte[] state = this.getData(GetState);
        return ReaderState.create(ExoNumber.toShort(state[0], state[1]));
    }

    /**
     * Изменение скорости обмена по COM-порту.
     * @author Namespace Stedd
     * @param baudrate возможная скорость обмена информацией со считывателем
     * @return успешность изменения скорости
     */
    public boolean uartBaudrate(Baudrate baudrate) {
        if (baudrate == null) {
            return false;
        }
        return this.uartBaudrate(baudrate.getDivisor());
    }

    /**
     * Изменение скорости обмена по COM-порту.
     * @author Namespace Stedd
     * @param divisor целая часть от (1500000 / BaudRate)
     * @return успешность изменения скорости
     */
    public boolean uartBaudrate(int divisor) {
        return this.applied(UARTBaudrate, (byte) Math.max(0, divisor));
    }

    /**
     * Инициализация микросхемы-считывателя.
     * <br>
     * Поскольку при включении питания считывателя микросхема-считыватель
     * выключена, то перед началом работы со считывателем должна быть выдана
     * команда 0x10 (если ответ отличен от нуля, команду необходимо повторить,
     * иначе дальнейшая работа со считывателем невозможна).
     * @author Namespace Stedd
     * @return успешность инициализации
     */
    public boolean mfrcOn() {
        return this.applied(MfrcOn);
    }

    /**
     * Гарантированная инициализация микросхемы-считывателя.
     * @author Namespace Stedd
     */
    public void mfrcOnGuaranteed() {
        this.mfrcOnGuaranteed(1000);
    }

    /**
     * Гарантированная инициализация микросхемы-считывателя.
     * @author Namespace Stedd
     * @param pause задержка между повторными попытками
     */
    public void mfrcOnGuaranteed(int pause) {
        while (!mfrcOn()) {
            // TODO: sleep.->.Math.max(0, pause);
            MrSandman.bringMeADream(pause);
        }
    }

    /**
     * Сброс/выключение электромагнитного поля (RF).
     * <br>
     * RF выключается, а затем, если Time period отличен от нуля, выжидается пауза
     * размером (Time period) мс, после чего RF включается снова.
     * @author Namespace Stedd
     * @return успешность сброса/выключения
     */
    public boolean mfrcRfOffOn() {
        return this.mfrcRfOffOn((short) 0);
    }

    /**
     * Сброс/выключение электромагнитного поля (RF).
     * <br>
     * RF выключается, а затем, если Time period отличен от нуля, выжидается пауза
     * размером (Time period) мс, после чего RF включается снова.
     * @author Namespace Stedd
     * @param delay значение задержки (мс)
     * @return успешность сброса/выключения
     */
    public boolean mfrcRfOffOn(short delay) {
        return this.applied(
                MfrcRfOffOn,
                ExoNumber.toByteArray((short) Math.max(0, delay))
        );
    }

    /**
     * Выдача серийного номера микросхемы-считывателя.
     * @author Namespace Stedd
     * @return серийный номер микросхемы-считывателя
     */
    public byte[] getMfrcSerialNumber() {
        return this.getData(GetMfrcSerialNumber);
    }

    /**
     * Управление выходными линиями.
     * @author Namespace Stedd
     * @param outMinusConnect необходимость подключения Out-
     * @param outPlusConnect необходимость подключения Out+
     * @return успешность управления
     */
    public boolean switches(boolean outMinusConnect, boolean outPlusConnect) {
        // Подготовка данных
        int outMinus = outMinusConnect ? 1 : 0;
        int outPlus = outPlusConnect ? 1 : 0;
        byte register = (byte) (0b110000 + (outPlus << 1 & 0b11) + (outMinus & 0b1));
        // Отправка самой команды
        return this.applied(Switches, register);
    }

    /**
     * Управление выходными линиями.
     * @author Namespace Stedd
     * @param outMinusConnect необходимость подключения Out-
     * @return успешность управления
     */
    public boolean switchOutMinus(boolean outMinusConnect) {
        // Подготовка данных
        int outMinus = outMinusConnect ? 1 : 0;
        byte register = (byte) (0b010000 + (outMinus & 0b1));
        // Отправка самой команды
        return this.applied(Switches, register);
    }

    /**
     * Управление выходными линиями.
     * @author Namespace Stedd
     * @param outPlusConnect необходимость подключения Out+
     * @return успешность управления
     */
    public boolean switchOutPlus(boolean outPlusConnect) {
        // Подготовка данных
        int outPlus = outPlusConnect ? 1 : 0;
        byte register = (byte) (0b100000 + (outPlus << 1 & 0b11));
        // Отправка самой команды
        return this.applied(Switches, register);
    }

    /**
     * Обмен в режиме T=CL.
     * @author Namespace Stedd
     * @param tclMode параметр опций
     * @param sendData буфер с данными для передачи
     * @return буфер для размещения принятых байт
     */
    public byte[] iso144434Exchange(TclMode tclMode, byte[] sendData) {
        // Формирование запроса и получение ответа
        MifareCmd cmd = ISO144434Exchange;
        byte[] request = ExoByte.mergeByteArrays(
                cmd.getAddress(),
                ExoByte.mergeByteArrays(
                        tclMode.getOption(),
                        ExoByte.mergeByteArrays(
                                ExoNumber.toByteArray((short) sendData.length),
                                sendData
                        )
                )
        );
        byte[] response = this.reader.receiveResponse(request);
        // Проверка ответа на корректность
        if (!cmd.isAnswerCorrect(response)) {
            return new byte[0];
        }
        // Определение количества принятых байт
        int startDataIndex = cmd.getAddress().length + 1;
        short recLen = ExoNumber.toShort(
                response[startDataIndex],
                response[startDataIndex + 1]
        );
        // Получение полезной информации и её валидация
        byte[] data = Arrays.copyOfRange(response, startDataIndex + 2, response.length);
        return data.length == recLen ? data : new byte[0];
    }

    /**
     * Переключение режима электромагнитного поля (RF).
     * @author Namespace Stedd
     * @param emFieldMode устанавливаемый режим электромагнитного поля
     * @param receivingSpeed устанавливаемая скорость приёма в режимах ISO 14443
     *                       (поток данных от карты к считывателю)
     * @param sendingSpeed устанавливаемая скорость передачи в режимах ISO 14443
     *                     (поток данных от считывателя к карте)
     * @return успешность переключения режима
     */
    public boolean mfrcSetRfMode(EmFieldMode emFieldMode, short receivingSpeed, short sendingSpeed) {
        // Проверка на присутствие режима электромагнитного поля
        if (emFieldMode == null) {
            return false;
        }
        // Формирование правильных байт
        byte rfMode = emFieldMode.toBits();
        rfMode = (byte) (rfMode << 2);
        rfMode = (byte) (rfMode + (EmFieldMode.Speed.getSpeedBits(receivingSpeed) & 0b11));
        rfMode = (byte) (rfMode << 2);
        rfMode = (byte) (rfMode + (EmFieldMode.Speed.getSpeedBits(sendingSpeed) & 0b11));
        // Отправка самой команды
        return this.applied(MfrcSetRfMode, rfMode);
    }

    /**
     * Выдача версии считывателя.
     * @author Namespace Stedd
     * @return версия считывателя
     */
    public byte[] getMfrcVersion() {
        return this.getData(GetMfrcVersion);
    }

    /**
     * Чтение конфигурации.
     * @author Namespace Stedd
     * @param fromFlash false – чтение конфигурации из RAM,
     *                  true – чтение конфигурации из Flash с записью в RAM
     * @param address адрес начального байта конфигурации {0..7}
     * @param length длина читаемой последовательности байт конфигурации {1..8}
     * @return считанная конфигурация
     */
    public byte[] readReaderConfig(boolean fromFlash, byte address, int length) {
        byte[] parameters = new byte[] {
                fromFlash ? (byte) 0x01 : (byte) 0x00,
                (byte) Math.clamp(address, 0, 7),
                (byte) Math.clamp(length, 1, 8)
        };
        byte[] response = this.readerConfig(parameters);
        return response.length == length ? response : new byte[length];
    }

    /**
     * Чтение конфигурации.
     * @author Namespace Stedd
     * @param fromFlash false – чтение конфигурации из RAM,
     *                  true – чтение конфигурации из Flash с записью в RAM
     * @param address адрес начального байта конфигурации {0..7}
     * @param length длина читаемой последовательности байт конфигурации {1..8}
     * @return считанная конфигурация
     */
    public byte[] readReaderConfig(boolean fromFlash, ReaderConfigurationAddress address, int length) {
        return this.readReaderConfig(fromFlash, address.getAddress(), length);
    }

    /**
     * Запись конфигурации.
     * @author Namespace Stedd
     * @param toFlash false – запись конфигурации в RAM,
     *                true – запись конфигурации во Flash и RAM
     * @param address адрес начального байта конфигурации {0..7}
     * @param data записываемые байты конфигурации
     * @return успех записи конфигурации
     */
    public boolean writeReaderConfig(boolean toFlash, byte address, byte... data) {
        data = Arrays.copyOf(data, Math.min(8, data.length));
        byte[] parameters = new byte[] {
                (byte) (toFlash ? 0x11 : (byte) 0x10),
                (byte) Math.clamp(address, 0, 7),
                (byte) data.length
        };
        return this.readerConfig(ExoByte.mergeByteArrays(parameters, data)).length > 0;
    }

    /**
     * Запись конфигурации.
     * @author Namespace Stedd
     * @param toFlash false – запись конфигурации в RAM,
     *                true – запись конфигурации во Flash и RAM
     * @param address адрес начального байта конфигурации {0..7}
     * @param data записываемые байты конфигурации
     * @return успех записи конфигурации
     */
    public boolean writeReaderConfig(boolean toFlash, ReaderConfigurationAddress address, byte... data) {
        return this.writeReaderConfig(toFlash, address.getAddress(), data);
    }

    /**
     * Сброс конфигурации.
     * @author Namespace Stedd
     * @param includeFlash false – сброс конфигурации в RAM к заводским настройкам,
     *                     true – Сброс конфигурации во Flash и в RAM к заводским настройкам
     * @param address адрес начального байта конфигурации {0..7}
     * @param length длина читаемой последовательности байт конфигурации {1..8}
     * @return успех сброса конфигурации
     */
    public boolean resetReaderConfig(boolean includeFlash, byte address, int length) {
        byte[] parameters = new byte[] {
                includeFlash ? (byte) 0x81 : (byte) 0x80,
                (byte) Math.clamp(address, 0, 7),
                (byte) Math.clamp(length, 1, 8)
        };
        // TODO: А конфигурация вообще возвращается сброшенная?)
        return this.readerConfig(parameters).length > 0;
    }

    /**
     * Сброс конфигурации.
     * @author Namespace Stedd
     * @param includeFlash false – сброс конфигурации в RAM к заводским настройкам,
     *                     true – Сброс конфигурации во Flash и в RAM к заводским настройкам
     * @param address адрес начального байта конфигурации {0..7}
     * @param length длина читаемой последовательности байт конфигурации {1..8}
     * @return успех сброса конфигурации
     */
    public boolean resetReaderConfig(boolean includeFlash, ReaderConfigurationAddress address, int length) {
        return this.resetReaderConfig(includeFlash, address.getAddress(), length);
    }

    /**
     * Работа с конфигурацией считывателя.
     * @author Namespace Stedd
     * @param parameters отправляемые параметры запроса
     * @return ответ считывателя
     */
    public byte[] readerConfig(byte[] parameters) {
        MifareCmd cmd = ReaderConfig;
        byte[] request = ExoByte.mergeByteArrays(
                cmd.getAddress(),
                parameters
        );
        byte[] response = this.reader.receiveResponse(request);
        return cmd.isAnswerCorrect(response) ?
                Arrays.copyOfRange(response, cmd.getAddress().length, response.length) :
                new byte[0];
    }

    /**
     * Проверка заполнения блока flash-памяти считывателя.
     * @author Namespace Stedd
     * @param address адрес блока во flash {0 ...239};
     * @return заполненность блока по указанному адресу
     */
    public boolean checkFlashValueFilled(int address) {
        // Проверка данных
        address = Math.clamp(address, 0, 239);
        // Выполнение команды
        return this.applied(CheckFlashValueFilled, ExoNumber.toByteArray((short) address));
    }

    /**
     * Сброс аутентификации считывателя.
     * <br>
     * Команда выполняет сброс аутентификации считывателя и установку режима
     * открытого обмена данными между считывателем и хостом.
     * @author Namespace Stedd
     * @return успешность сброса аутентификации
     */
    public boolean resetCryptoAuthenticateReader() {
        // TODO: ?AuthType.Enum?
        byte authType = (byte) 0x00;
        byte[] keyNumber = { 0x00, 0x00 };
        byte[] data = ExoByte.mergeByteArrays(
                new byte[] { authType },
                keyNumber
        );
        return this.applied(CryptoAuthenticateReader, data);
    }

    /**
     * Аутентификация считывателя.
     * <br>
     * Команда выполняет аутентификацию считывателя и установку режима
     * шифрованного обмена данными между считывателем и хостом.
     * @author Namespace Stedd
     * @param keyNumber номер блока данных flash-памяти считывателя,
     *                  используемый в качестве ключа AES при шифрованном обмене.
     * @param key сам ключ, находящийся в указанном номере блока
     * @return успешность аутентификации
     */
    public boolean cryptoAuthenticateReader(byte[] keyNumber, byte[] key) {
        // Аутентификация:
        // IN: AuthType[1] = 0xAA; KeyNumber[2]
        // OUT: EncKeyNrRndB[16]
        byte authType = (byte) 0xaa;
        keyNumber = Arrays.copyOf(keyNumber, Math.min(2, keyNumber.length));
        byte[] data = ExoByte.mergeByteArrays(
                new byte[] { authType },
                keyNumber
        );
        byte[] encKeyNrRndB = this.getData(CryptoAuthenticateReader, data);
        // 3. Host: RndBh[16] = Dec(IV[16], EncKeyNrRndB[16], KeyNh[16]);
        byte[] iv = new byte[16];
        byte[][] aesDecrypted = aesDecrypting(iv, encKeyNrRndB, key);
        iv = aesDecrypted[0];
        byte[] rndBh = aesDecrypted[1];
        // 4. Host: RndBh’[16] = ЦиклСдвигВлевоНаОдинБайт(RndBh[16]);
        // byte[] shiftedRndBh = EB.leftShift(rndBh, 1);
        byte[] shiftedRndBh = rndBh;
        for (int i = 0; i < shiftedRndBh.length; i++) {
            shiftedRndBh[i] = ExoByte.leftShift(shiftedRndBh[i], 1);
        }
        // 5. Host: генерация RndA[16];
        byte[] rndA = ExoCollection.generateByteArray(16);
        // 6. Host: RndARndBh’[32] = RndA[16] || RndBh’[16];
        byte[] rndAShiftedRndBh = ExoByte.mergeByteArrays(rndA, shiftedRndBh);
        // 7. Host: EncKeyNhRndARndBh’[32] = Enc(IV[16], RndARndBh’[32], KeyNh[16]);
        byte[][] aesEncrypted = aesEncrypting(iv, rndAShiftedRndBh, key);
        iv = aesEncrypted[0];
        byte[] encKeyNhRndAShiftedRndBh = aesEncrypted[1];
        // IN 0x6F
        // IN: 0xAF; KeyNumber[2]; EncKeyNhRndARndBh’[32]
        // OUT: EncKeyNrRndAr’[16]
        authType = (byte) 0xaf;
        data[0] = authType;
        data = ExoByte.mergeByteArrays(data, encKeyNhRndAShiftedRndBh);
        byte[] encKeyNrShiftedRndAr = this.getData(CryptoAuthenticateReader, data);
        // 14.Host: RndArh’[16] = Dec(IV[16], EncKeyNrRndAr’[16], KeyNh[16]);
        byte[] shiftedRndAr = aesDecrypting(iv, encKeyNrShiftedRndAr, key)[1];
        // 15.Host: RndA’[16] = ЦиклСдвигВлевоНаОдинБайт(RndA[16]);
        byte[] shiftedRndA = rndA;
        for (int i = 0; i < shiftedRndA.length; i++) {
            shiftedRndA[i] = ExoByte.leftShift(shiftedRndA[i], 1);
        }
        // 16.Host: Сравнение(RndA’[16], RndArh’[16])
        return Arrays.equals(shiftedRndA, shiftedRndAr);
        // TODO: It's too long time to programming this, let's try letter...
    }

    /**
     * Очистка flash-памяти с ключами.
     * @author Namespace Stedd
     * @return успешность очистки flash-памяти
     */
    public boolean eraseFlash() {
        // PassPhrase[4] – константное выражение для защиты от случайного стирания
        byte[] passPhrase = { (byte) 0x21, (byte) 0x43, (byte) 0x65, (byte) 0x87 };
        return this.applied(EraseFlash, passPhrase);
    }

    /**
     * Комплексная активация карт ISO 14443-A из состояния IDLE.
     * @author Namespace Stedd
     * @param receivingSpeed устанавливаемая скорость приёма в режимах ISO 14443
     *                       (поток данных от карты к считывателю)
     * @param sendingSpeed устанавливаемая скорость передачи в режимах ISO 14443
     *                     (поток данных от считывателя к карте)
     * @param delayBeforeRfReset длительность [ms] отключения поля перед включением (0..127)
     * @param delayAfterRfReset дополнительная пауза [ms] после включения поля (0..127)
     * @param tclDisable отключение автоматического перехода в T=CL (0 - не отключать, 1 - отключить)
     * @param cid логический идентификатор карты для обмена по протоколу T=CL,
     *            любое число в диапазоне 0..14 (см. ISO 14443-3 7.10.6)
     * @return результат комплексной активации карт ISO 14443-A из состояния IDLE
     */
    public Iso14443AActivation iso14443AActivateEx(
            short receivingSpeed,
            short sendingSpeed,
            byte delayBeforeRfReset,
            byte delayAfterRfReset,
            boolean tclDisable,
            byte cid) {
        byte[] data = this.iso14443ActivateEx(
                EmFieldMode.ISO14443A,
                receivingSpeed, sendingSpeed,
                delayBeforeRfReset, delayAfterRfReset,
                tclDisable, cid
        );
        return Iso14443AActivation.of(data);
    }

    /**
     * Комплексная активация карт ISO 14443-B из состояния IDLE.
     * @author Namespace Stedd
     * @param receivingSpeed устанавливаемая скорость приёма в режимах ISO 14443
     *                       (поток данных от карты к считывателю)
     * @param sendingSpeed устанавливаемая скорость передачи в режимах ISO 14443
     *                     (поток данных от считывателя к карте)
     * @param delayBeforeRfReset длительность [ms] отключения поля перед включением (0..127)
     * @param delayAfterRfReset дополнительная пауза [ms] после включения поля (0..127)
     * @param tclDisable отключение автоматического перехода в T=CL (0 - не отключать, 1 - отключить)
     * @param cid логический идентификатор карты для обмена по протоколу T=CL,
     *            любое число в диапазоне 0..14 (см. ISO 14443-3 7.10.6)
     * @param applicationFamilyIdentifier идентификатор семейства приложений
     * @param atqbExtendedIncluding требование считывателя использовать расширенный ATQB
     * @param tempSlotCount количество временных слотов
     * @return результат комплексной активации карт ISO 14443-B из состояния IDLE
     */
    public Iso14443BActivation iso14443BActivateEx(
            short receivingSpeed,
            short sendingSpeed,
            byte delayBeforeRfReset,
            byte delayAfterRfReset,
            boolean tclDisable,
            byte cid,
            byte applicationFamilyIdentifier,
            boolean atqbExtendedIncluding,
            int tempSlotCount) {
        // Формирование дополнительных параметров
        byte parameters = (byte) (((atqbExtendedIncluding ? 1 : 0) << 4) + Math.clamp(tempSlotCount, 0b0, 0b111));
        byte[] data = this.iso14443ActivateEx(
                EmFieldMode.ISO14443B,
                receivingSpeed, sendingSpeed,
                delayBeforeRfReset, delayAfterRfReset,
                tclDisable, cid,
                applicationFamilyIdentifier, parameters
        );
        return Iso14443BActivation.of(data);
    }

    /**
     * Комплексная активация карт ISO 14443-A и ISO 14443-B из состояния IDLE.
     * @author Namespace Stedd
     * @param type тип карты: 0 - ISO14443A; 1 - ISO14443B
     * @param receivingSpeed устанавливаемая скорость приёма в режимах ISO 14443
     *                       (поток данных от карты к считывателю)
     * @param sendingSpeed устанавливаемая скорость передачи в режимах ISO 14443
     *                     (поток данных от считывателя к карте)
     * @param delayBeforeRfReset длительность [ms] отключения поля перед включением (0..127)
     * @param delayAfterRfReset дополнительная пауза [ms] после включения поля (0..127)
     * @param tclDisable отключение автоматического перехода в T=CL (0 - не отключать, 1 - отключить)
     * @param cid логический идентификатор карты для обмена по протоколу T=CL,
     *            любое число в диапазоне 0..14 (см. ISO 14443-3 7.10.6)
     * @param iso14443BParameters дополнительные параметры для ISO14443B
     * @return результат активации карт
     */
    public byte[] iso14443ActivateEx(
            EmFieldMode type,
            short receivingSpeed,
            short sendingSpeed,
            byte delayBeforeRfReset,
            byte delayAfterRfReset,
            boolean tclDisable,
            byte cid,
            byte... iso14443BParameters) {
        // Проверка типа на пригодность
        if (type == null) {
            return new byte[0];
        }
        // Type (бит 4) + Baudrate (биты 0..3)
        byte rfMode = type.toSpeedingBits(receivingSpeed, sendingSpeed);
        //TIP RfReset[1]
        // Длительность [ms] отключения поля перед включением (0..127) – биты 7..4
        // +
        // Дополнительная пауза [ms] после включения поля (0..127) – биты 3..0
        delayBeforeRfReset = (byte) (Math.clamp(delayBeforeRfReset, 0, 127) / 8);
        delayAfterRfReset = (byte) (Math.clamp(delayAfterRfReset, 0, 127) / 8);
        byte rfReset = (byte) (delayBeforeRfReset << 4 + delayAfterRfReset);
        // DisableTCL (бит 7) + CID (биты 0..3)
        byte tclMode = (byte) (((tclDisable ? 1 : 0) << 7) + Math.clamp(cid, 0, 14));
        // Формирование самого запроса
        return this.getData(ISO14443ActivateEx, ExoByte.mergeByteArrays(
                new byte[] { rfMode, rfReset, tclMode },
                iso14443BParameters
        ));
    }

    /**
     * Запись адреса устройства.
     * @author Namespace Stedd
     * @param address новый адрес устройства
     * @return успешность записи
     */
    public boolean writeDeviceAddress(byte address) {
        return this.applied(WriteDeviceAddress, address);
    }

    /**
     * Запись во flash-память блока с ключом.
     * @author Namespace Stedd
     * @param address адрес блока во flash {0..239}
     * @param key записываемое значение ключа
     * @return успешность записи блока
     */
    public boolean writeFlashValue(int address, byte[] key) {
        // Проверка данных
        if (key.length != 16) {
            return false;
        }
        // address = Math.max(0, Math.min(address, 239));
        // address = Math.min(239, Math.max(0, address));
        address = Math.clamp(address, 0, 239);
        // Выполнение команды
        return this.applied(WriteFlashValue, ExoByte.mergeByteArrays(
                // TODO: byte[]... ?
                ExoNumber.toByteArray((short) address),
                key
        ));
    }

    /**
     * Чтение адреса устройства.
     * @author Namespace Stedd
     * @return адрес устройства
     */
    public byte readDeviceAddress() {
        return this.getByte(ReadDeviceAddress);
    }

    /**
     * Выдача уникального идентификатора считывателя.
     * @author Namespace Stedd
     * @return уникальный идентификатор считывателя
     */
    public byte[] getReaderID() {
        return this.getData(GetReaderID);
    }

    /**
     * Перезагрузка считывателя.
     * @author Namespace Stedd
     * @param readerId уникальный идентификатор считывателя
     * @return успешность перезагрузки
     */
    public boolean readerRestart(byte[] readerId) {
        if (readerId.length != 16) {
            return false;
        }
        return this.applied(ReaderRestart, readerId);
    }

    /**
     * Расшифровывание сообщение по AES.
     * @author Namespace Stedd
     * @param iv специальный блок
     * @param encKeyNrRndB зашифрованное сообщение
     * @param key ключ AES
     * @return расшифрованное сообщение
     */
    @Deprecated
    @Notify("Временное решение, исправь!")
    public static byte[][] aesDecrypting(byte[] iv, byte[] encKeyNrRndB, byte[] key) {
        return new byte[][] { iv, encKeyNrRndB, key };
    }

    /**
     * Зашифровывание сообщение по AES.
     * @author Namespace Stedd
     * @param iv специальный блок
     * @param encKeyNrRndB сообщение
     * @param key ключ AES
     * @return зашифрованное сообщение
     */
    @Deprecated
    @Notify("Временное решение, исправь!")
    public static byte[][] aesEncrypting(byte[] iv, byte[] encKeyNrRndB, byte[] key) {
        return new byte[][] { iv, encKeyNrRndB, key };
    }

}
